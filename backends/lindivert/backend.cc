// Linux packet backend on the lindivert kernel module (pocs/linux_kernel_module_backend.md): the module matches packets with a filter
// program, copies them into a ring shared with this process and, for a channel that does not only sniff, holds the original until
// the engine sends (resumes) or discards (drops) it. The same contract as the NFQUEUE backend, without the netlink round trip per
// packet and without nftables.
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <vector>

#include "filter_program.h"
#include "lindivert.h"
#include "log.h"
#include "module.h"
#include "packet_backend.h"
#include "payload_hash.h"
#include "lindivert_abi.h"
#include "internal.h"

#include "../linux_shared/privileges.h"

LOG_DEFAULT_GROUP(logging::group::lindivert)

namespace backend {
namespace {
	// The ring only has to absorb the bursts between two reads of the engine's reader thread: a slot is free again as soon as it is read,
	// not when its packet gets a verdict. A packet that does not fit a slot is let through unchanged (see recv()).
	constexpr uint32_t kSlots	  = 2048;
	constexpr uint32_t kSlotBytes = 4096;
	// How long the module keeps a packet nobody answered for before it lets it go (its fail-open horizon), and how many packets one
	// channel may hold at once; the NFQUEUE backend's queue is 16384 packets long and has no time limit.
	constexpr uint32_t kHoldMs	= 120000;
	constexpr uint32_t kMaxHeld = 16384;
	constexpr uint32_t kMinIpv4 = 20;

	/// Backend-private state stored in PacketMeta::native.
	struct NativeMeta
	{
		uint64_t id;
		uint64_t payload_hash;
		uint32_t length;
	};
	static_assert(sizeof(NativeMeta) <= sizeof(PacketMeta::native), "PacketMeta::native is too small");

	using lindivertb::hash_payload;

	std::string describe_layers(uint32_t layers)
	{
		std::string text;
		auto		add = [&](const char* name) {
			if (!text.empty())
				text += " + ";
			text += name;
		};
		if (layers & LINDIVERT_OPEN_LOCAL_IN)
			add("input");
		if (layers & LINDIVERT_OPEN_LOCAL_OUT)
			add("output");
		if (layers & LINDIVERT_OPEN_FORWARD)
			add("forward");
		return text.empty() ? "no hook" : text + (text.find('+') == std::string::npos ? " hook" : " hooks");
	}

	class LindivertChannel;
	std::mutex				  channels_mutex;
	std::vector<LindivertChannel*> channels;

	class LindivertChannel final : public PacketChannel
	{
	public:
		explicit LindivertChannel(bool sniff) : sniff_(sniff) {}

		~LindivertChannel() override { close(); }

		bool start(const OpenOptions& options, const lindivertf::Program& program, std::string& error)
		{
			event_fd_ = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
			if (event_fd_ < 0)
			{
				error = std::string("eventfd failed: ") + std::strerror(errno);
				return false;
			}

			std::vector<lindivert_program_set> sets;
			sets.reserve(program.sets.size());
			for (const lindivertf::SetData& set : program.sets)
			{
				const uint32_t per_element = set.kind == LINDIVERT_SET_PORTS ? 2 : 1;
				sets.push_back({set.kind, static_cast<uint32_t>(set.elems.size() / per_element), set.elems.data()});
			}
			const lindivert_program compiled = {
				program.insns.data(),
				static_cast<uint32_t>(program.insns.size()),
				sets.data(),
				static_cast<uint32_t>(sets.size()),
				program.layers,
			};
			const lindivert_open_config config = {
				kSlots,
				kSlotBytes,
				options.priority,
				kHoldMs,
				kMaxHeld,
				sniff_ ? 1 : 0,
			};
			if (lindivert_open_program(&config, &compiled, &handle_) < 0)
			{
				error = std::string("opening Lindivert handle failed: ") + std::strerror(errno) +
						(errno == EPERM ? " (CAP_NET_ADMIN is required)" : "");
				return false;
			}
			description_ = describe_layers(program.layers);
			std::lock_guard<std::mutex> lock(channels_mutex);
			channels.push_back(this);
			return true;
		}

		/// Single consumer: one thread at a time reads a channel.
		IoStatus recv(uint8_t* buffer, uint32_t capacity, uint32_t& length, PacketMeta& meta, std::string& error) override
		{
			length = 0;
			for (;;)
			{
				if (shutdown_.load())
					return IoStatus::closed;
				lindivert_packet packet = {};
				size_t packet_length = 0;
				const int received = lindivert_receive(handle_, buffer, capacity, &packet_length, &packet);
				const bool too_large = received < 0 && errno == EMSGSIZE;
				if (received == 0 || too_large)
				{
					const uint32_t caplen = packet.captured_length;
					const bool held = (packet.flags & LINDIVERT_PACKET_F_HELD) != 0;
					// Only whole, well-formed IPv4 packets that fit the engine's buffer are handed over; the rest goes on unchanged
					if (too_large || (packet.flags & LINDIVERT_PACKET_F_TRUNCATED) != 0 || caplen != packet.length || caplen < kMinIpv4 ||
						(buffer[0] >> 4) != 4 ||
						caplen > capacity)
					{
						LOG_DEBUG_GROUP(logging::group::lindivert_packet,
										"packet %llu (%u bytes, captured %u) not handed to the engine: letting it through unchanged",
										static_cast<unsigned long long>(packet.id),
										packet.length,
										caplen);
						++passed_through_;
						if (held)
							resume_unchanged(packet.id);
						continue;
					}
					length = static_cast<uint32_t>(packet_length);
					meta = PacketMeta{};
					meta.outbound = packet.hook != LINDIVERT_HOOK_LOCAL_IN;
					meta.if_index = packet.hook == LINDIVERT_HOOK_LOCAL_OUT ? packet.ifindex_out : packet.ifindex_in;
					meta.timestamp = static_cast<int64_t>(packet.timestamp_ns / 1000);
					const NativeMeta native{packet.id, hash_payload(buffer, caplen), caplen};
					std::memcpy(meta.native, &native, sizeof(native));
					return IoStatus::ok;
				}
				if (errno != EAGAIN)
				{
					error = std::string("receiving from Lindivert failed: ") + std::strerror(errno);
					LOG_ERROR("lindivert channel: %s", error.c_str());
					return IoStatus::error;
				}

				const int fd = lindivert_fd(handle_);
				if (fd < 0)
				{
					error = std::string("getting Lindivert descriptor failed: ") + std::strerror(errno);
					return IoStatus::error;
				}
				pollfd fds[2] = {{fd, POLLIN, 0}, {event_fd_, POLLIN, 0}};
				if (::poll(fds, 2, -1) < 0)
				{
					if (errno == EINTR)
						continue;
					error = std::string("poll failed: ") + std::strerror(errno);
					LOG_ERROR("lindivert channel: %s", error.c_str());
					return IoStatus::error;
				}
				if ((fds[1].revents & POLLIN) != 0 || shutdown_.load())
					return IoStatus::closed;
				if ((fds[0].revents & (POLLERR | POLLNVAL)) != 0)
				{
					error = "the lindivert device reported an error";
					LOG_ERROR("lindivert channel: %s", error.c_str());
					return IoStatus::error;
				}
			}
		}

		IoStatus send(const uint8_t* packet, uint32_t length, const PacketMeta& meta, uint32_t& sent, std::string& error) override
		{
			sent = 0;
			if (sniff_)
			{
				sent = length;
				return IoStatus::ok;
			}
			lindivert_verdict  item	  = make_resume(packet, length, meta);
			const IoStatus status = submit(&item, 1, error);
			if (status != IoStatus::ok)
				return status;
			return finish(item, length, sent, error);
		}

		// One ioctl releases up to LINDIVERT_MAX_VERDICTS packets, in order
		void send_batch(SendItem* items, size_t count) override
		{
			if (sniff_)
			{
				for (size_t index = 0; index < count; ++index)
				{
					items[index].status = IoStatus::ok;
					items[index].sent	= items[index].length;
				}
				return;
			}
			if (count >= 2)
				LOG_DEBUG("lindivert channel: batch resume of %zu packets", count);
			std::vector<lindivert_verdict> verdicts(count);
			for (size_t index = 0; index < count; ++index)
				verdicts[index] = make_resume(items[index].packet, items[index].length, *items[index].meta);
			for (size_t first = 0; first < count; first += LINDIVERT_MAX_VERDICTS)
			{
				const size_t   chunk = std::min<size_t>(LINDIVERT_MAX_VERDICTS, count - first);
				std::string	   error;
				const IoStatus status = submit(verdicts.data() + first, chunk, error);
				for (size_t index = first; index < first + chunk; ++index)
				{
					SendItem& item = items[index];
					item.status	   = status;
					if (status != IoStatus::ok)
					{
						item.error = error;
						continue;
					}
					item.status = finish(verdicts[index], item.length, item.sent, item.error);
				}
			}
		}

		void discard(const PacketMeta& meta) override
		{
			if (sniff_)
				return;
			lindivert_verdict item = {};
			item.id			   = reinterpret_cast<const NativeMeta*>(meta.native)->id;
			item.verdict	   = LINDIVERT_V_DROP;
			std::string error;
			if (submit(&item, 1, error) == IoStatus::ok && item.status != 0 && item.status != ENOENT)
				LOG_WARN("lindivert channel: dropping packet %llu failed: %s",
						 static_cast<unsigned long long>(item.id),
						 std::strerror(static_cast<int>(item.status)));
		}

		std::string description() const override { return description_; }

		void shutdown_recv() override
		{
			shutdown_.store(true);
			if (event_fd_ >= 0)
			{
				const uint64_t				   one	   = 1;
				[[maybe_unused]] const ssize_t written = ::write(event_fd_, &one, sizeof(one));
			}
		}

		void close() override
		{
			if (closed_.exchange(true))
				return;
			shutdown_recv();
			{
				std::lock_guard<std::mutex> lock(channels_mutex);
				for (size_t index = 0; index < channels.size(); ++index)
					if (channels[index] == this)
					{
						channels.erase(channels.begin() + static_cast<long>(index));
						break;
					}
			}
			// Closing the handle stops it, resumes anything still held, and releases its mappings.
			lindivert_close(handle_);
			handle_ = nullptr;
			if (event_fd_ >= 0)
				::close(event_fd_);
			event_fd_ = -1;
			LOG_DEBUG("lindivert channel closed (%llu packets passed through unchanged, %llu verdicts came too late)",
					  static_cast<unsigned long long>(passed_through_.load()),
					  static_cast<unsigned long long>(late_.load()));
		}

		bool read_stats(lindivert_stats& stats) const { return handle_ != nullptr && lindivert_get_stats(handle_, &stats) == 0; }
		uint64_t late() const { return late_.load(); }
		uint64_t passed_through() const { return passed_through_.load(); }

	private:
		// An unchanged packet resumes as it is, so the kernel keeps its offload and checksum state; changed bytes replace it. The engine
		// has already recomputed the checksums of what it changed.
		lindivert_verdict make_resume(const uint8_t* packet, uint32_t length, const PacketMeta& meta) const
		{
			const NativeMeta* native  = reinterpret_cast<const NativeMeta*>(meta.native);
			lindivert_verdict	  verdict = {};
			verdict.id				  = native->id;
			if (length == native->length && hash_payload(packet, length) == native->payload_hash)
			{
				verdict.verdict = LINDIVERT_V_RESUME;
				return verdict;
			}
			verdict.verdict = LINDIVERT_V_RESUME_MOD;
			verdict.data	= static_cast<__u64>(reinterpret_cast<uintptr_t>(packet));
			verdict.len		= length;
			return verdict;
		}

		IoStatus submit(lindivert_verdict* items, size_t count, std::string& error)
		{
			lindivert_verdict_args args = {};
			args.items				= static_cast<__u64>(reinterpret_cast<uintptr_t>(items));
			args.count				= static_cast<__u32>(count);
			const int fd = lindivert_fd(handle_);
			if (fd < 0 || ::ioctl(fd, LINDIVERT_IOC_VERDICT, &args) < 0)
			{
				error = std::string("LINDIVERT_IOC_VERDICT failed: ") + std::strerror(errno);
				LOG_ERROR("lindivert channel: %s", error.c_str());
				return IoStatus::error;
			}
			return IoStatus::ok;
		}

		IoStatus finish(const lindivert_verdict& item, uint32_t length, uint32_t& sent, std::string& error)
		{
			if (item.status == 0)
			{
				sent = length;
				return IoStatus::ok;
			}
			if (item.status == ENOENT)
			{
				// The packet was already released: the fail-open horizon passed (or the channel is closing). It left unchanged and
				// late; there is nothing more to do for it.
				++late_;
				LOG_WARN("lindivert channel: packet %llu was already released by the module (held longer than %u ms?)",
						 static_cast<unsigned long long>(item.id),
						 kHoldMs);
				sent = length;
				return IoStatus::ok;
			}
			// The module refused the new bytes (not a whole IPv4 packet) and still holds the original: let that go
			resume_unchanged(item.id);
			error = std::string("the module refused the packet: ") + std::strerror(static_cast<int>(item.status));
			LOG_ERROR("lindivert channel: %s (packet %llu)", error.c_str(), static_cast<unsigned long long>(item.id));
			return IoStatus::error;
		}

		void resume_unchanged(uint64_t id)
		{
			lindivert_verdict item = {};
			item.id			   = id;
			item.verdict	   = LINDIVERT_V_RESUME;
			std::string ignored;
			submit(&item, 1, ignored);
		}

		const bool			  sniff_;
		lindivert_handle*	  handle_	  = nullptr;
		int					  event_fd_	  = -1;
		std::string			  description_;
		std::atomic<bool>	  shutdown_{false};
		std::atomic<bool>	  closed_{false};
		std::atomic<uint64_t> late_{0};
		std::atomic<uint64_t> passed_through_{0};
	};

	void unload_at_exit()
	{
		lindivertb::unload_if_loaded_here();
	}
}  // namespace

const char* name()
{
	return "lindivert";
}

bool initialize()
{
	// The module is loaded by check_privileges(), after the options are parsed, so --help and config errors never touch the kernel.
	return true;
}

bool check_privileges(std::string& error)
{
	if (!linux_shared::check_privileges(error))
		return false;
	if (!lindivertb::ensure_module(error))
		return false;
	static std::once_flag registered;
	std::call_once(registered, [] { std::atexit(unload_at_exit); });
	return true;
}

std::unique_ptr<PacketChannel> open(const OpenOptions& options, std::string& error)
{
	lindivertf::Program program;
	uint32_t	   position = 0;
	if (!lindivertf::compile_program(options.filter, program, error, position, options.forward, options.include_forward))
	{
		error += " (at position " + std::to_string(position) + ")";
		LOG_ERROR_GROUP(logging::group::lindivert_filter, "could not compile filter '%s': %s", options.filter.c_str(), error.c_str());
		return nullptr;
	}
	if (const std::string refusal = lindivertf::verify_program(program); !refusal.empty())
	{
		error = refusal;
		LOG_ERROR_GROUP(logging::group::lindivert_filter, "filter '%s' cannot be used: %s", options.filter.c_str(), error.c_str());
		return nullptr;
	}
	LOG_DEBUG_GROUP(logging::group::lindivert_filter,
					"compiled filter '%s' (forward = %d, include_forward = %d) into %zu instruction(s), %zu set(s), %s",
					options.filter.c_str(),
					options.forward ? 1 : 0,
					options.include_forward ? 1 : 0,
					program.insns.size(),
					program.sets.size(),
					describe_layers(program.layers).c_str());
	auto channel = std::make_unique<LindivertChannel>(options.sniff);
	if (!channel->start(options, program, error))
	{
		LOG_ERROR("lindivert: could not open a channel for filter '%s': %s", options.filter.c_str(), error.c_str());
		return nullptr;
	}
	LOG_DEBUG("lindivert: opened a %s channel on %s for filter '%s' (priority %d)",
			  options.sniff ? "sniffing" : "holding",
			  channel->description().c_str(),
			  options.filter.c_str(),
			  static_cast<int>(options.priority));
	return channel;
}

void configure_shaping(const ShapingConfig&)
{
}

std::unique_ptr<ShapeStage> open_shape_stage(const ShapeSpec&, std::string& reason)
{
	reason = "the lindivert module backend has no kernel shaping stage; packets are held in the module and released by the engine";
	return nullptr;
}

bool validate_filter(const std::string& filter, bool forward, std::string& error, uint32_t& position)
{
	lindivertf::Program program;
	if (!lindivertf::compile_program(filter, program, error, position, forward, false))
		return false;
	const std::string refusal = lindivertf::verify_program(program);
	if (!refusal.empty())
	{
		error	 = refusal;
		position = 0;
		return false;
	}
	return true;
}

#ifdef LAGSW_FEATURE_BACKEND_MONITOR
std::string monitor_status(uint64_t /*interval_ms*/, uint32_t backlog_threshold)
{
	static std::mutex mutex;
	static uint64_t	  previous_lost	   = 0;
	static uint64_t	  previous_expired = 0;
	static bool		  previous_backlog = false;
	// The module's counters are a handful of per-CPU sums per handle, cheap enough to read at every refresh
	uint64_t handles = 0, held_now = 0, lost = 0, expired = 0, passed = 0, late = 0;
	{
		std::lock_guard<std::mutex> lock(channels_mutex);
		for (const LindivertChannel* channel : channels)
		{
			lindivert_stats stats = {};
			if (!channel->read_stats(stats))
				continue;
			++handles;
			held_now += stats.held_now;
			// A packet the ring or the hold limit had no room for went on unheld: the engine never saw it
			lost += stats.dropped_full + stats.pass_limit;
			expired += stats.expired;
			passed += channel->passed_through();
			late += channel->late();
		}
	}
	std::lock_guard<std::mutex> lock(mutex);
	const bool					losing	 = lost > previous_lost;
	const bool					expiring = expired > previous_expired;
	const bool					backlog	 = held_now >= backlog_threshold;
	if (losing)
		LOG_WARN_GROUP(logging::group::lindivert_monitor,
					   "the lindivert module let %llu packets through unheld (ring or hold limit full)",
					   static_cast<unsigned long long>(lost - previous_lost));
	if (expiring)
		LOG_WARN_GROUP(logging::group::lindivert_monitor,
					   "the lindivert module released %llu held packets on its own (no verdict in time)",
					   static_cast<unsigned long long>(expired - previous_expired));
	if (backlog && !previous_backlog)
		LOG_WARN_GROUP(logging::group::lindivert_monitor,
					   "%llu packets are held in the lindivert module (threshold %u)",
					   static_cast<unsigned long long>(held_now),
					   backlog_threshold);
	else if (!backlog && previous_backlog)
		LOG_INFO_GROUP(logging::group::lindivert_monitor, "the lindivert backlog cleared (%llu held)", static_cast<unsigned long long>(held_now));
	previous_lost	 = lost;
	previous_expired = expired;
	previous_backlog = backlog;
	std::string line = "lindivert: " + std::to_string(handles) + " handle(s) held " + std::to_string(held_now) + " unheld " +
					   std::to_string(lost) + " expired " + std::to_string(expired) + " passed " + std::to_string(passed) + " late " +
					   std::to_string(late);
	return losing || expiring || backlog ? line + " [!]" : line;
}
#endif

}  // namespace backend
