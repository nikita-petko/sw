// Phase 8 stress tools for the lindivert module (pocs/lindivert_hardening.md, steps 10-16). Run in a network namespace with the module loaded:
//   swbench stress teardown [--seconds S] [--seed N]       races on one handle: STOP/START, VERDICT, SET_PROGRAM/SET_FILTER, INJECT,
//                                                          mmap/munmap, poll and STATS from separate threads while packets flow, then
//                                                          STOP/close under them, many rounds
//   swbench stress chains [--seconds S] [--seed N] [--handles N] [--pool yes]
//                                                          many handles of mixed priority, mode and hooks, started, stopped and
//                                                          reopened at random under load; every packet must arrive exactly once.
//                                                          --pool yes: 12 equal holding handles on two hooks (the release-mark pool)
//   swbench stress churn [--iterations N] [--seed N]       a child per iteration in its own network namespace, killed or left to exit
//                                                          with packets held
//   swbench stress limits [--what rings|held|expiry|fork|all]   resource limits and abuse
//   swbench stress cycle --ms T [--hold yes] [--port P]    one handle on FORWARD for T ms with immediate verdicts and program swaps
//   swbench stress edge-send --dst IP --port P --count N [--options yes]   datagrams of 1 B .. 60000 B (fragments, IP options)
//   swbench stress edge-recv --port P --count N [--seconds S]
// SWB_FAIL=1 in the environment says that allocation failures are being injected: loss is then allowed, duplicates and corruption are not.
// Exit status 0: the checks of the scenario held. Everything is also printed as key=value.
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <string>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <poll.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "filter_program.h"
#include "lindivert_ring.h"

namespace {
const char kDev[]		= "/dev/" LINDIVERT_DEVICE_NAME;
uint16_t   g_port		= 9000;
bool	   g_inject_failures = false;

struct Opts
{
	std::vector<std::string> v;
	std::string				 get(const char* name, const char* fallback) const
	{
		for (size_t i = 0; i + 1 < v.size(); ++i)
			if (v[i] == name)
				return v[i + 1];
		return fallback;
	}
	long num(const char* name, const char* fallback) const { return std::atol(get(name, fallback).c_str()); }
	bool yes(const char* name) const { return get(name, "no") != "no"; }
};

uint64_t now_ms()
{
	timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return static_cast<uint64_t>(ts.tv_sec) * 1000ull + static_cast<uint64_t>(ts.tv_nsec) / 1000000ull;
}

struct Rng
{
	uint64_t s;
	explicit Rng(uint64_t seed) : s(seed * 2862933555777941757ull + 3037000493ull) {}
	uint64_t next()
	{
		s ^= s << 13;
		s ^= s >> 7;
		s ^= s << 17;
		return s;
	}
	uint32_t below(uint32_t n) { return n ? static_cast<uint32_t>(next() % n) : 0; }
};

void watchdog_fired(int)
{
	static const char message[] = "stress: the watchdog fired, the run hung\n";
	if (write(2, message, sizeof(message) - 1) < 0)
		_exit(3);
	_exit(3);
}

void arm_watchdog(long seconds)
{
	signal(SIGALRM, watchdog_fired);
	alarm(static_cast<unsigned>(seconds));
}

long mem_available_kb()
{
	FILE* f = fopen("/proc/meminfo", "r");
	if (!f)
		return -1;
	char line[256];
	long value = -1;
	while (fgets(line, sizeof(line), f))
		if (std::sscanf(line, "MemAvailable: %ld kB", &value) == 1)
			break;
	fclose(f);
	return value;
}

// Live objects of one slab cache; -1 when /proc/slabinfo is not there
long slab_active(const char* name)
{
	FILE* f = fopen("/proc/slabinfo", "r");
	if (!f)
		return -1;
	char line[512];
	long value = -1;
	const size_t length = std::strlen(name);
	while (fgets(line, sizeof(line), f))
		if (!std::strncmp(line, name, length) && line[length] == ' ')
		{
			long active = 0;
			if (std::sscanf(line + length, " %ld", &active) == 1)
				value = active;
			break;
		}
	fclose(f);
	return value;
}

// With SWB_FAIL=1 the calling thread asks the kernel to fail the allocations it flagged (failslab, see t_faultinj in test_lindivert_hold.sh). Done per thread, in
// the threads that only call the module, so that this program's own page faults and exec are not what fails.
void fail_this_thread()
{
	const char* on = std::getenv("SWB_FAIL");
	if (!on || !std::strcmp(on, "0"))
		return;
	const int fd = open("/proc/thread-self/make-it-fail", O_WRONLY);
	if (fd >= 0)
	{
		if (write(fd, "1", 1) < 0)
		{
		}
		close(fd);
	}
}

// ---- a handle ----
struct Handle
{
	int			   fd		   = -1;
	unsigned char* data		   = nullptr;
	size_t		   data_bytes  = 0;
	lindivert_cons*	   cons		   = nullptr;
	uint64_t	   cons_offset = 0;
	lindivert_ring_view view{};
	unsigned		flags = 0;
	bool			hold() const { return (flags & LINDIVERT_OPEN_HOLD) != 0; }
};

// 0, or the errno that stopped it
int open_handle(Handle& h, unsigned flags, int priority, unsigned slots, unsigned slot_bytes, unsigned hold_ms = 0, unsigned max_held = 0, bool map = true)
{
	h		= Handle{};
	h.flags = flags;
	const int fd = open(kDev, O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return errno;
	lindivert_open_args args = {};
	args.slots			 = slots;
	args.slot_bytes		 = slot_bytes;
	args.flags			 = flags;
	args.priority		 = priority;
	args.hold_ms		 = hold_ms;
	args.max_held		 = max_held;
	if (ioctl(fd, LINDIVERT_IOC_OPEN, &args) < 0)
	{
		const int e = errno;
		close(fd);
		return e;
	}
	h.fd		  = fd;
	h.data_bytes  = args.data_bytes;
	h.cons_offset = args.cons_offset;
	if (map)
	{
		void* d = mmap(nullptr, args.data_bytes, PROT_READ, MAP_SHARED, fd, 0);
		void* c = d == MAP_FAILED ? MAP_FAILED : mmap(nullptr, static_cast<size_t>(sysconf(_SC_PAGESIZE)), PROT_READ | PROT_WRITE, MAP_SHARED, fd, static_cast<off_t>(args.cons_offset));
		if (c == MAP_FAILED)
		{
			const int e = errno;
			if (d != MAP_FAILED)
				munmap(d, args.data_bytes);
			close(fd);
			h = Handle{};
			return e;
		}
		h.data = static_cast<unsigned char*>(d);
		h.cons = static_cast<lindivert_cons*>(c);
		lindivert_ring_view_init(&h.view, d, args.hdr_bytes, h.cons);
	}
	lindivert_tuple tuple = {};
	tuple.proto		  = IPPROTO_UDP;
	tuple.dport		  = htons(g_port);
	ioctl(fd, LINDIVERT_IOC_SET_FILTER, &tuple);
	return 0;
}

void close_handle(Handle& h)
{
	if (h.data)
		munmap(h.data, h.data_bytes);
	if (h.cons)
		munmap(h.cons, static_cast<size_t>(sysconf(_SC_PAGESIZE)));
	if (h.fd >= 0)
		close(h.fd);
	h = Handle{};
}

// Reads what the ring holds, hands the slots back and gives the held packets a verdict: RESUME, or DROP for drop_pct percent of them.
// Returns the number of verdicts given.
unsigned serve(Handle& h, Rng& rng, unsigned drop_pct)
{
	if (h.fd < 0 || !h.data)
		return 0;
	const uint32_t n = std::min<uint32_t>(lindivert_ring_avail(&h.view), h.view.hdr->slots);
	if (!n)
		return 0;
	std::vector<lindivert_verdict> verdicts;
	for (uint32_t i = 0; i < n; ++i)
	{
		const lindivert_slot_hdr* slot = lindivert_ring_slot(&h.view, i);
		if (h.hold() && (slot->flags & LINDIVERT_SLOT_F_HELD) && slot->id)
		{
			lindivert_verdict v = {};
			v.id			= slot->id;
			v.verdict		= rng.below(100) < drop_pct ? LINDIVERT_V_DROP : LINDIVERT_V_RESUME;
			verdicts.push_back(v);
		}
	}
	lindivert_ring_release(&h.view, n);
	size_t offset = 0;
	while (offset < verdicts.size())
	{
		const size_t	   count = std::min<size_t>(LINDIVERT_MAX_VERDICTS, verdicts.size() - offset);
		lindivert_verdict_args args	 = {};
		args.items				 = static_cast<__u64>(reinterpret_cast<uintptr_t>(verdicts.data() + offset));
		args.count				 = static_cast<__u32>(count);
		ioctl(h.fd, LINDIVERT_IOC_VERDICT, &args);
		offset += count;
	}
	return static_cast<unsigned>(verdicts.size());
}

bool start_handle(Handle& h)
{
	return ioctl(h.fd, LINDIVERT_IOC_START) == 0;
}

lindivert_abi_stats stats_of(const Handle& h)
{
	lindivert_abi_stats stats = {};
	ioctl(h.fd, LINDIVERT_IOC_STATS, &stats);
	return stats;
}

// ---- traffic: sequence-numbered UDP with a payload that is a function of the sequence number ----
constexpr size_t kMinPayload = 12;

void fill_payload(unsigned char* p, uint64_t seq, uint32_t size)
{
	std::memcpy(p, &seq, 8);
	std::memcpy(p + 8, &size, 4);
	for (uint32_t i = kMinPayload; i < size; ++i)
		p[i] = static_cast<unsigned char>(seq * 31 + i * 7);
}

bool check_payload(const unsigned char* p, ssize_t n, uint64_t& seq)
{
	if (n < static_cast<ssize_t>(kMinPayload))
		return false;
	uint32_t size;
	std::memcpy(&seq, p, 8);
	std::memcpy(&size, p + 8, 4);
	if (size != static_cast<uint32_t>(n))
		return false;
	for (uint32_t i = kMinPayload; i < size; ++i)
		if (p[i] != static_cast<unsigned char>(seq * 31 + i * 7))
			return false;
	return true;
}

struct Udp
{
	int						   rx = -1, tx = -1;
	sockaddr_in				   to{};
	std::vector<uint8_t>	   seen;
	std::vector<uint8_t>	   sent_ok;
	std::vector<unsigned char> buf	 = std::vector<unsigned char>(70000);	// receive side
	std::vector<unsigned char> txbuf = std::vector<unsigned char>(70000);	// send side: another thread may be draining
	uint64_t				   corrupt = 0, received = 0, send_errors = 0;

	Udp() = default;
	Udp(const Udp&) = delete;
	Udp& operator=(const Udp&) = delete;
	~Udp()
	{
		if (rx >= 0)
			close(rx);
		if (tx >= 0)
			close(tx);
	}

	bool up(size_t max_seq, const char* ip = "127.0.0.1", bool bind_rx = true)
	{
		seen.assign(max_seq, 0);
		sent_ok.assign(max_seq, 0);
		to.sin_family = AF_INET;
		to.sin_port	  = htons(g_port);
		inet_pton(AF_INET, ip, &to.sin_addr);
		const int big = 256 << 20;
		if (bind_rx)
		{
			rx = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
			setsockopt(rx, SOL_SOCKET, SO_RCVBUFFORCE, &big, sizeof(big));
			sockaddr_in local = to;
			if (rx < 0 || bind(rx, reinterpret_cast<sockaddr*>(&local), sizeof(local)) < 0)
				return false;
		}
		tx = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
		setsockopt(tx, SOL_SOCKET, SO_SNDBUFFORCE, &big, sizeof(big));
		return tx >= 0;
	}
	// 0, or the errno
	int send(uint64_t seq, uint32_t size)
	{
		fill_payload(txbuf.data(), seq, size);
		if (sendto(tx, txbuf.data(), size, 0, reinterpret_cast<sockaddr*>(&to), sizeof(to)) < 0)
		{
			++send_errors;
			return errno;
		}
		if (seq < sent_ok.size())
			sent_ok[seq] = 1;
		return 0;
	}
	void drain()
	{
		for (;;)
		{
			const ssize_t n = recv(rx, buf.data(), buf.size(), MSG_DONTWAIT);
			if (n < 0)
				return;
			uint64_t seq = 0;
			if (!check_payload(buf.data(), n, seq) || seq >= seen.size())
			{
				++corrupt;
				continue;
			}
			++received;
			if (seen[seq] < 255)
				++seen[seq];
		}
	}
	struct Verdict
	{
		uint64_t sent = 0, received_once = 0, missing = 0, duplicates = 0, phantom = 0;
	};
	Verdict tally() const
	{
		Verdict r;
		for (size_t i = 0; i < seen.size(); ++i)
		{
			if (sent_ok[i])
			{
				++r.sent;
				if (seen[i] == 1)
					++r.received_once;
				else if (!seen[i])
					++r.missing;
			}
			else if (seen[i])
				++r.phantom;
			if (seen[i] > 1)
				r.duplicates += seen[i] - 1u;
		}
		return r;
	}
};

uint32_t pick_size(Rng& rng)
{
	switch (rng.below(10))
	{
		case 0: return 12;
		case 1: return 1400;
		case 2: return 3000 + rng.below(3000);	// above the usual slot size: copied truncated, or passed unheld when too big
		default: return 12 + rng.below(1000);
	}
}

unsigned random_layers(Rng& rng)
{
	switch (rng.below(3))
	{
		case 0: return LINDIVERT_OPEN_LOCAL_OUT;
		case 1: return LINDIVERT_OPEN_LOCAL_IN;
		default: return LINDIVERT_OPEN_LOCAL_OUT | LINDIVERT_OPEN_LOCAL_IN;
	}
}

std::vector<lindivertf::Program> make_programs()
{
	std::vector<lindivertf::Program> out;
	for (const char* text : {"udp.DstPort == 9000", "udp", "ip.DstAddr == 127.0.0.1 and udp.DstPort == 9000", "udp and not udp.DstPort == 1"})
	{
		lindivertf::Program p;
		std::string	   error;
		uint32_t	   position = 0;
		if (lindivertf::compile_program(text, p, error, position) && lindivertf::verify_program(p).empty())
			out.push_back(std::move(p));
	}
	return out;
}

size_t build_udp_packet(unsigned char* out, uint32_t payload)
{
	std::memset(out, 0, sizeof(iphdr) + sizeof(udphdr) + payload);
	auto* ip	 = reinterpret_cast<iphdr*>(out);
	auto* udp	 = reinterpret_cast<udphdr*>(out + sizeof(iphdr));
	ip->version	 = 4;
	ip->ihl		 = 5;
	ip->ttl		 = 64;
	ip->protocol = IPPROTO_UDP;
	ip->tot_len	 = htons(static_cast<uint16_t>(sizeof(iphdr) + sizeof(udphdr) + payload));
	inet_pton(AF_INET, "127.0.0.1", &ip->saddr);
	ip->daddr	= ip->saddr;
	udp->source = htons(40000);
	udp->dest	= htons(g_port);
	udp->len	= htons(static_cast<uint16_t>(sizeof(udphdr) + payload));
	return sizeof(iphdr) + sizeof(udphdr) + payload;
}

void lo_up()
{
	const int s = socket(AF_INET, SOCK_DGRAM, 0);
	ifreq	  ifr = {};
	std::strncpy(ifr.ifr_name, "lo", IFNAMSIZ - 1);
	if (s >= 0 && ioctl(s, SIOCGIFFLAGS, &ifr) == 0)
	{
		ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
		ioctl(s, SIOCSIFFLAGS, &ifr);
	}
	if (s >= 0)
		close(s);
}

// ---- stress teardown ----
struct Counters
{
	std::atomic<uint64_t> ok{0}, failed{0};
};

int run_teardown(const Opts& opts)
{
	const long seconds = opts.num("--seconds", "20");
	const long seed	   = opts.num("--seed", "1");
	arm_watchdog(seconds * 4 + 120);
	lo_up();
	Udp net;
	if (!net.up(1))
	{
		std::fprintf(stderr, "stress: cannot set up the sockets\n");
		return 1;
	}
	const std::vector<lindivertf::Program> programs = make_programs();
	const unsigned					  lo	   = if_nametoindex("lo");
	const unsigned					  page	   = static_cast<unsigned>(sysconf(_SC_PAGESIZE));
	Counters						  calls;
	uint64_t						  rounds = 0, open_failed = 0;
	const uint64_t					  end = now_ms() + static_cast<uint64_t>(seconds) * 1000;

	while (now_ms() < end)
	{
		Rng		 rng(static_cast<uint64_t>(seed) * 7919 + rounds);
		Handle	 h;
		const unsigned flags = (rng.below(3) ? LINDIVERT_OPEN_HOLD : 0u) | random_layers(rng);
		if (open_handle(h, flags, static_cast<int>(rng.below(7)) * 100 - 300, 256, 2048 + LINDIVERT_SLOT_HDR_BYTES, rng.below(2) ? 20 : 0, rng.below(2) ? 64 : 0))
		{
			++open_failed;
			continue;
		}
		++rounds;
		if (rng.below(8))
			start_handle(h);
		const int		  fd   = h.fd;
		std::atomic<bool> done{false};
		auto			  note = [&](int rc) { (rc >= 0 ? calls.ok : calls.failed)++; };
		std::vector<std::thread> threads;

		threads.emplace_back([&, s = rng.next()] {	// sender
			fail_this_thread();
			Rng r(s);
			while (!done)
			{
				net.send(0, pick_size(r));
				if (r.below(4) == 0)
					usleep(r.below(200));
			}
		});
		threads.emplace_back([&] {	// receiver: keeps the socket from filling
			while (!done)
			{
				net.drain();
				usleep(500);
			}
		});
		threads.emplace_back([&, s = rng.next()] {	// reader: resumes and drops
			fail_this_thread();
			Rng r(s);
			while (!done)
			{
				serve(h, r, 10);
				usleep(r.below(300));
			}
		});
		threads.emplace_back([&, s = rng.next()] {	// verdicts for ids that may or may not exist, with garbage modifications
			fail_this_thread();
			Rng							r(s);
			std::vector<unsigned char>	bytes(4000);
			while (!done)
			{
				lindivert_verdict items[8] = {};
				const unsigned count   = 1 + r.below(8);
				for (unsigned i = 0; i < count; ++i)
				{
					items[i].id		  = 1 + r.below(2048);
					items[i].verdict  = r.below(5);
					if (items[i].verdict == LINDIVERT_V_RESUME_MOD || r.below(8) == 0)
					{
						for (auto& b : bytes)
							b = static_cast<unsigned char>(r.next());
						bytes[0]	  = 0x45;
						items[i].data = r.below(6) ? static_cast<__u64>(reinterpret_cast<uintptr_t>(bytes.data())) : 0;
						items[i].len  = r.below(3000);
						items[i].flags = r.below(4);
					}
				}
				lindivert_verdict_args args = {};
				args.items				= static_cast<__u64>(reinterpret_cast<uintptr_t>(items));
				args.count				= count;
				note(ioctl(fd, LINDIVERT_IOC_VERDICT, &args));
			}
		});
		threads.emplace_back([&, s = rng.next()] {	// STOP and START
			fail_this_thread();
			Rng r(s);
			while (!done)
			{
				note(ioctl(fd, r.below(2) ? LINDIVERT_IOC_STOP : LINDIVERT_IOC_START));
				usleep(r.below(1500));
			}
		});
		threads.emplace_back([&, s = rng.next()] {	// a new filter, as a tuple or as a program
			fail_this_thread();
			Rng r(s);
			while (!done)
			{
				if (!programs.empty() && r.below(2))
					note(lindivertf::install_program(fd, programs[r.below(static_cast<uint32_t>(programs.size()))]));
				else
				{
					lindivert_tuple t = {};
					t.proto		  = r.below(3) ? IPPROTO_UDP : 0;
					t.dport		  = r.below(3) ? htons(g_port) : 0;
					note(ioctl(fd, LINDIVERT_IOC_SET_FILTER, &t));
				}
				usleep(r.below(800));
			}
		});
		threads.emplace_back([&, s = rng.next()] {	// injection
			fail_this_thread();
			Rng			  r(s);
			unsigned char packet[2048];
			while (!done)
			{
				lindivert_inject_args args = {};
				args.data			   = static_cast<__u64>(reinterpret_cast<uintptr_t>(packet));
				args.len			   = static_cast<__u32>(build_udp_packet(packet, 12 + r.below(400)));
				args.flags			   = LINDIVERT_CALC_IP | LINDIVERT_CALC_L4;
				args.ifindex		   = lo;
				note(ioctl(fd, LINDIVERT_IOC_INJECT, &args));
				usleep(r.below(600));
			}
		});
		threads.emplace_back([&, s = rng.next()] {	// mmap and munmap of the ring, the consumer page and things that are not either
			fail_this_thread();
			Rng r(s);
			while (!done)
			{
				off_t  offset = 0;
				size_t length = h.data_bytes;
				int	   prot	  = PROT_READ;
				switch (r.below(4))
				{
					case 1: offset = static_cast<off_t>(h.cons_offset); length = page; prot = PROT_READ | PROT_WRITE; break;
					case 2: offset = static_cast<off_t>(page) * r.below(8); length = static_cast<size_t>(page) * (1 + r.below(4)); break;
					case 3: prot = PROT_READ | PROT_WRITE; break;
					default: break;
				}
				void* p = mmap(nullptr, length, prot, MAP_SHARED, fd, offset);
				if (p != MAP_FAILED)
				{
					(void)*static_cast<volatile char*>(p);
					munmap(p, length);
					calls.ok++;
				}
				else
					calls.failed++;
				usleep(r.below(500));
			}
		});
		threads.emplace_back([&] {	// poll and STATS
			while (!done)
			{
				pollfd p = {fd, POLLIN, 0};
				poll(&p, 1, 1);
				lindivert_abi_stats stats;
				note(ioctl(fd, LINDIVERT_IOC_STATS, &stats));
			}
		});

		usleep(30000 + rng.below(120000));
		switch (rng.below(3))
		{
			case 0: ioctl(fd, LINDIVERT_IOC_STOP); close(fd); break;
			case 1: close(fd); break;
			default: close(fd); usleep(rng.below(3000)); break;
		}
		h.fd = -1;
		usleep(5000);
		done = true;
		for (auto& t : threads)
			t.join();
		close_handle(h);
	}

	// What is left behind must still work
	Handle h;
	Rng	   rng(1);
	const int rc = open_handle(h, LINDIVERT_OPEN_LOCAL_OUT, 0, 64, 2048 + LINDIVERT_SLOT_HDR_BYTES);
	const bool still_works = rc == 0 && start_handle(h);
	close_handle(h);
	std::printf("stress_teardown rounds=%llu open_failed=%llu ioctl_ok=%llu ioctl_failed=%llu still_works=%d\n",
				static_cast<unsigned long long>(rounds), static_cast<unsigned long long>(open_failed), static_cast<unsigned long long>(calls.ok.load()),
				static_cast<unsigned long long>(calls.failed.load()), still_works ? 1 : 0);
	return still_works && rounds > 0 ? 0 : 1;
}

// ---- stress chains ----
int run_chains(const Opts& opts)
{
	const long seconds = opts.num("--seconds", "20");
	const long seed	   = opts.num("--seed", "1");
	const bool pool	   = opts.yes("--pool");
	const size_t count = static_cast<size_t>(pool ? 12 : opts.num("--handles", "12"));
	arm_watchdog(seconds * 4 + 120);
	lo_up();
	constexpr size_t kMaxSeq = 4u << 20;
	Udp				 net;
	if (!net.up(kMaxSeq))
	{
		std::fprintf(stderr, "stress: cannot set up the sockets\n");
		return 1;
	}
	Rng							rng(static_cast<uint64_t>(seed));
	const std::vector<lindivertf::Program> programs = make_programs();
	std::vector<Handle>			hs(count);
	std::vector<bool>			started(count, false);
	static const int			priorities[] = {0, 0, 50, 50, -50, 100, 0};
	auto reopen = [&](size_t i) {
		close_handle(hs[i]);
		const unsigned flags = pool ? (LINDIVERT_OPEN_HOLD | LINDIVERT_OPEN_LOCAL_OUT | LINDIVERT_OPEN_LOCAL_IN) : ((rng.below(4) ? LINDIVERT_OPEN_HOLD : 0u) | random_layers(rng));
		const int	   prio	 = pool ? 0 : priorities[rng.below(7)];
		started[i]			 = false;
		if (open_handle(hs[i], flags, prio, 512, 2048 + LINDIVERT_SLOT_HDR_BYTES) == 0)
			started[i] = start_handle(hs[i]);
	};
	for (size_t i = 0; i < count; ++i)
		reopen(i);

	uint64_t	   seq = 0, actions = 0;
	fail_this_thread();
	const uint64_t end = now_ms() + static_cast<uint64_t>(seconds) * 1000;
	auto serve_all = [&] {
		for (auto& h : hs)
			serve(h, rng, 0);
	};
	const long packets_for_pool = 300;
	while (pool ? static_cast<long>(seq) < packets_for_pool : now_ms() < end)
	{
		const unsigned burst = 1 + rng.below(40);
		for (unsigned k = 0; k < burst && seq < kMaxSeq; ++k)
		{
			int rc = net.send(seq, pick_size(rng));
			for (int retry = 0; rc && retry < 20; ++retry)
			{
				serve_all();
				net.drain();
				rc = net.send(seq, pick_size(rng));
			}
			if (!rc)
				++seq;
		}
		serve_all();
		net.drain();
		if (!pool && rng.below(100) < 20)
		{
			const size_t i = rng.below(static_cast<uint32_t>(count));
			++actions;
			switch (rng.below(5))
			{
				case 0: ioctl(hs[i].fd, LINDIVERT_IOC_STOP); started[i] = false; break;
				case 1: if (!started[i]) started[i] = start_handle(hs[i]); break;
				case 2: case 3: reopen(i); break;
				default:
					if (!programs.empty())
						lindivertf::install_program(hs[i].fd, programs[rng.below(static_cast<uint32_t>(programs.size()))]);
					break;
			}
		}
	}

	// How often was each handle given a packet (a packet must be held at most once per handle and hook)
	unsigned double_held = 0;
	if (pool)
		for (auto& h : hs)
			if (stats_of(h).held > seq)
				++double_held;
	// Stopping hands every held packet back; then everything that was sent has to arrive, once
	for (auto& h : hs)
		if (h.fd >= 0)
			ioctl(h.fd, LINDIVERT_IOC_STOP);
	for (int i = 0; i < 200; ++i)
	{
		serve_all();
		net.drain();
		usleep(10000);
		const Udp::Verdict v = net.tally();
		if (v.missing == 0)
			break;
	}
	for (auto& h : hs)
		close_handle(h);
	net.drain();
	const Udp::Verdict v = net.tally();
	std::printf("stress_chains handles=%zu pool=%d sent=%llu received_once=%llu missing=%llu duplicates=%llu corrupt=%llu phantom=%llu actions=%llu double_held=%u\n",
				count, pool ? 1 : 0, static_cast<unsigned long long>(v.sent), static_cast<unsigned long long>(v.received_once), static_cast<unsigned long long>(v.missing),
				static_cast<unsigned long long>(v.duplicates), static_cast<unsigned long long>(net.corrupt), static_cast<unsigned long long>(v.phantom),
				static_cast<unsigned long long>(actions), double_held);
	const bool loss_ok = g_inject_failures;
	return (v.duplicates == 0 && net.corrupt == 0 && v.phantom == 0 && (v.missing == 0 || loss_ok) && v.sent > 0) ? 0 : 1;
}

// ---- stress churn ----
struct ChurnResult
{
	uint64_t dev_dropped;
	uint64_t held;
	uint64_t finished;
};

[[noreturn]] void churn_child(int variant, uint64_t seed, ChurnResult* result, bool baseline)
{
	Rng rng(seed);
	if (unshare(CLONE_NEWNET))
		_exit(10);
	lo_up();
	const char* dst = "127.0.0.1";
	if (variant == 3)
	{
		if (std::system("ip link add v0 type veth peer name v1 && ip addr add 10.99.0.1/24 dev v0 && ip link set v0 up && ip link set v1 up") != 0)
		{
			std::fprintf(stderr, "churn: cannot create the veth pair in the new namespace\n");
			_exit(11);
		}
		dst = "10.99.0.5";
	}
	Udp net;
	if (!net.up(64, dst, variant != 3))	 // 10.99.0.5 is not an address of this host: nothing to bind to
		_exit(12);
	Handle h;
	// --baseline yes: the same namespaces and traffic without the module, to tell its cost from the kernel's own
	if (!baseline)
	{
		if (open_handle(h, LINDIVERT_OPEN_HOLD | LINDIVERT_OPEN_LOCAL_OUT | LINDIVERT_OPEN_LOCAL_IN, 0, 128, 2048 + LINDIVERT_SLOT_HDR_BYTES, 0, 0, false))
			_exit(13);
		if (!start_handle(h))
			_exit(14);
	}
	for (int i = 0; i < 40; ++i)
		net.send(static_cast<uint64_t>(i), 100 + rng.below(1000));
	switch (variant)
	{
		case 0: _exit(0);
		case 1: close_handle(h); _exit(0);
		case 2:
			for (uint64_t i = 0;; ++i)
				net.send(i % 64, 100);
		default:
			if (std::system("ip link del v0") != 0)
				_exit(15);
			usleep(30000);
			const lindivert_abi_stats stats = stats_of(h);
			result->dev_dropped		= stats.dev_dropped;
			result->held			= stats.held;
			result->finished		= 1;
			_exit(0);
	}
}

int run_churn(const Opts& opts)
{
	const long iterations = opts.num("--iterations", "100");
	const long seed		  = opts.num("--seed", "1");
	arm_watchdog(iterations * 2 + 300);
	auto* results = static_cast<ChurnResult*>(mmap(nullptr, sizeof(ChurnResult), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
	Rng	  rng(static_cast<uint64_t>(seed));
	const long netns_before = slab_active("net_namespace");
	uint64_t   bad_children = 0, dev_dropped = 0, dev_held = 0, device_cases = 0;
	for (long i = 0; i < iterations; ++i)
	{
		const int variant = static_cast<int>(i % 4);
		*results		  = ChurnResult{};
		const pid_t pid	  = fork();
		if (pid < 0)
			return 1;
		if (pid == 0)
			churn_child(variant, rng.next(), results, opts.yes("--baseline"));
		if (variant == 2)
		{
			usleep(1000 + rng.below(8000));
			kill(pid, SIGKILL);
		}
		int status = 0;
		waitpid(pid, &status, 0);
		const bool killed = WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
		if (!killed && !(WIFEXITED(status) && WEXITSTATUS(status) == 0))
			++bad_children;
		if (variant == 3 && results->finished)
		{
			++device_cases;
			dev_dropped += results->dev_dropped;
			dev_held += results->held;
		}
	}
	// Namespaces are freed by a worker after the last reference is gone; a handle that kept one would show here
	long netns_after = slab_active("net_namespace");
	for (int i = 0; i < 600 && netns_before >= 0 && netns_after > netns_before + 1; ++i)
	{
		usleep(100000);
		netns_after = slab_active("net_namespace");
	}
	std::printf("stress_churn iterations=%ld bad_children=%llu device_cases=%llu held_before_device_removal=%llu dev_dropped=%llu netns_before=%ld netns_after=%ld\n", iterations,
				static_cast<unsigned long long>(bad_children), static_cast<unsigned long long>(device_cases), static_cast<unsigned long long>(dev_held),
				static_cast<unsigned long long>(dev_dropped), netns_before, netns_after);
	// The namespace count is reported, not judged here: the kernel itself leaves namespaces behind (see t_stress_churn, which compares a run with
	// the module against one without)
	// every held packet of a device that was removed must have been dropped by the notifier
	const bool devices_ok = dev_dropped >= dev_held || device_cases == 0;
	return bad_children == 0 && devices_ok ? 0 : 1;
}

// ---- stress limits ----
int limit_rings()
{
	const long	 before = mem_available_kb();
	std::vector<Handle> rings;
	int			 last_error = 0;
	// Stops with the memory in sight of running out, so that the test is the module's refusal or growth, not the OOM killer
	while (rings.size() < 64 && mem_available_kb() > 1200 * 1024)
	{
		Handle h;
		last_error = open_handle(h, 0, 0, 65536, 4096, 0, 0, false);
		if (last_error)
			break;
		rings.push_back(h);
	}
	const long used_kb = before - mem_available_kb();
	const size_t opened = rings.size();
	for (auto& h : rings)
		close_handle(h);
	usleep(500000);
	const long freed_kb = mem_available_kb() - (before - used_kb);
	std::printf("limit_rings opened=%zu ring_mb_each=256 used_mb=%ld freed_mb=%ld last_error=%d refused=%d\n", opened, used_kb / 1024, freed_kb / 1024, last_error, last_error != 0 ? 1 : 0);
	// Memory has to come back; whether there is a cap is reported, not required (see the module's limits in the doc)
	return opened > 0 && freed_kb >= used_kb * 9 / 10 ? 0 : 1;
}

int limit_held()
{
	lo_up();
	constexpr uint64_t kPackets = 70000;
	Udp				   net;
	if (!net.up(kPackets))
		return std::fprintf(stderr, "limit_held: sockets: %s\n", std::strerror(errno)), 1;
	Handle h;
	if (const int e = open_handle(h, LINDIVERT_OPEN_HOLD | LINDIVERT_OPEN_LOCAL_OUT, 0, 65536, 2048 + LINDIVERT_SLOT_HDR_BYTES, 120000, LINDIVERT_MAX_HELD))
		return std::fprintf(stderr, "limit_held: open: %s\n", std::strerror(e)), 1;
	start_handle(h);
	for (uint64_t i = 0; i < kPackets; ++i)
		net.send(i, 1200);
	const lindivert_abi_stats at_peak = stats_of(h);
	close_handle(h);
	for (int i = 0; i < 300; ++i)
	{
		net.drain();
		if (net.tally().missing == 0)
			break;
		usleep(10000);
	}
	const Udp::Verdict v = net.tally();
	std::printf("limit_held sent=%llu held_peak=%llu held_now_at_peak=%llu expired=%llu pass_limit=%llu dropped_full=%llu received_once=%llu missing=%llu duplicates=%llu\n", static_cast<unsigned long long>(v.sent),
				static_cast<unsigned long long>(at_peak.held), static_cast<unsigned long long>(at_peak.held_now), static_cast<unsigned long long>(at_peak.expired),
				static_cast<unsigned long long>(at_peak.pass_limit), static_cast<unsigned long long>(at_peak.dropped_full),
				static_cast<unsigned long long>(v.received_once), static_cast<unsigned long long>(v.missing), static_cast<unsigned long long>(v.duplicates));
	// all of them held (70000 > the limit): the limit is what stops it, the rest passes unheld and still arrives
	return at_peak.held_now <= LINDIVERT_MAX_HELD && at_peak.held_now + at_peak.expired >= LINDIVERT_MAX_HELD && v.duplicates == 0 && net.corrupt == 0 && (v.missing == 0 || g_inject_failures) ? 0 : 1;
}

int limit_expiry()
{
	lo_up();
	constexpr uint64_t kPackets = 20000;
	Udp				   net;
	if (!net.up(kPackets))
		return std::fprintf(stderr, "limit_expiry: sockets: %s\n", std::strerror(errno)), 1;
	Handle h;
	if (const int e = open_handle(h, LINDIVERT_OPEN_HOLD | LINDIVERT_OPEN_LOCAL_OUT, 0, 4096, 2048 + LINDIVERT_SLOT_HDR_BYTES, 1, 0, false))
		return std::fprintf(stderr, "limit_expiry: open: %s\n", std::strerror(e)), 1;
	start_handle(h);
	fail_this_thread();
	for (uint64_t i = 0; i < kPackets; ++i)
	{
		net.send(i, 200);
		if (i % 256 == 0)
			net.drain();
	}
	for (int i = 0; i < 300 && net.tally().missing; ++i)
	{
		net.drain();
		usleep(10000);
	}
	const lindivert_abi_stats  s = stats_of(h);
	const Udp::Verdict v = net.tally();
	close_handle(h);
	std::printf("limit_expiry sent=%llu held=%llu expired=%llu flushed=%llu received_once=%llu missing=%llu duplicates=%llu\n", static_cast<unsigned long long>(v.sent),
				static_cast<unsigned long long>(s.held), static_cast<unsigned long long>(s.expired), static_cast<unsigned long long>(s.flushed),
				static_cast<unsigned long long>(v.received_once), static_cast<unsigned long long>(v.missing), static_cast<unsigned long long>(v.duplicates));
	return v.duplicates == 0 && net.corrupt == 0 && (v.missing == 0 || g_inject_failures) && s.expired > 0 ? 0 : 1;
}

int limit_fork()
{
	lo_up();
	Udp net;
	if (!net.up(64))
		return std::fprintf(stderr, "limit_fork: sockets: %s\n", std::strerror(errno)), 1;
	Handle h;
	if (const int e = open_handle(h, LINDIVERT_OPEN_HOLD | LINDIVERT_OPEN_LOCAL_OUT, 0, 64, 2048 + LINDIVERT_SLOT_HDR_BYTES, 60000, 0, false))
		return std::fprintf(stderr, "limit_fork: open: %s\n", std::strerror(e)), 1;
	start_handle(h);
	for (int i = 0; i < 10; ++i)
		net.send(static_cast<uint64_t>(i), 100);
	const pid_t pid = fork();
	if (pid == 0)
	{
		// The child owns the same open file: it can still use it
		lindivert_abi_stats s = {};
		const int	rc = ioctl(h.fd, LINDIVERT_IOC_STATS, &s);
		usleep(400000);
		_exit(rc == 0 && s.held_now == 10 ? 0 : 1);
	}
	close(h.fd);  // the parent's copy goes first: the packets stay held while the child has the file
	usleep(150000);
	net.drain();
	const uint64_t early = net.received;
	int			   status = 0;
	waitpid(pid, &status, 0);	// the last copy closes: the held packets are let go
	for (int i = 0; i < 200 && net.tally().missing; ++i)
	{
		net.drain();
		usleep(10000);
	}
	const Udp::Verdict v = net.tally();
	std::printf("limit_fork child_status=%d held_while_child_alive=%llu sent=%llu received_once=%llu missing=%llu\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1,
				static_cast<unsigned long long>(10 - early), static_cast<unsigned long long>(v.sent), static_cast<unsigned long long>(v.received_once), static_cast<unsigned long long>(v.missing));
	return WIFEXITED(status) && WEXITSTATUS(status) == 0 && early == 0 && v.missing == 0 && v.duplicates == 0 ? 0 : 1;
}

int run_limits(const Opts& opts)
{
	arm_watchdog(600);
	const std::string what = opts.get("--what", "all");
	int				  rc   = 0;
	if (what == "rings" || what == "all")
		rc |= limit_rings();
	if (what == "held" || what == "all")
		rc |= limit_held();
	if (what == "expiry" || what == "all")
		rc |= limit_expiry();
	if (what == "fork" || what == "all")
		rc |= limit_fork();
	return rc;
}

// ---- stress cycle: a handle that lives for a moment, for the module reload loop ----
int run_cycle(const Opts& opts)
{
	arm_watchdog(120);
	g_port				   = static_cast<uint16_t>(opts.num("--port", "9000"));
	const long milliseconds = opts.num("--ms", "100");
	const bool hold		   = opts.yes("--hold");
	Handle	   h;
	if (open_handle(h, (hold ? LINDIVERT_OPEN_HOLD : 0u) | LINDIVERT_OPEN_FORWARD, 0, 1024, 2048 + LINDIVERT_SLOT_HDR_BYTES))
	{
		std::fprintf(stderr, "stress cycle: cannot open a handle: %s\n", std::strerror(errno));
		return 1;
	}
	const std::vector<lindivertf::Program> programs = make_programs();
	if (!start_handle(h))
		return 1;
	std::printf("ready\n");
	std::fflush(stdout);
	Rng			   rng(now_ms());
	const uint64_t end = now_ms() + static_cast<uint64_t>(milliseconds);
	while (now_ms() < end)
	{
		serve(h, rng, 0);
		if (opts.yes("--swap") && !programs.empty())
			lindivertf::install_program(h.fd, programs[rng.below(static_cast<uint32_t>(programs.size()))]);
		usleep(200);
	}
	close_handle(h);
	return 0;
}

// ---- stress edge-send / edge-recv ----
int run_edge_send(const Opts& opts)
{
	arm_watchdog(300);
	g_port				= static_cast<uint16_t>(opts.num("--port", "9000"));
	const long count	= opts.num("--count", "90");
	Udp		   net;
	if (!net.up(static_cast<size_t>(count), opts.get("--dst", "10.10.2.2").c_str(), false))
		return 1;
	if (opts.yes("--options"))
	{
		// record route (the gateway writes its address into it) and an end-of-list byte: the header grows by 8 bytes
		const unsigned char options[8] = {IPOPT_RR, 7, 4, 0, 0, 0, 0, IPOPT_END};
		if (setsockopt(net.tx, IPPROTO_IP, IP_OPTIONS, options, sizeof(options)) < 0)
			std::fprintf(stderr, "stress edge-send: IP_OPTIONS: %s\n", std::strerror(errno));
	}
	static const uint32_t sizes[] = {1, 100, 1000, 1472, 1473, 2999, 8000, 20000, 60000};
	long sent = 0;
	for (long i = 0; i < count; ++i)
	{
		int rc = net.send(static_cast<uint64_t>(i), std::max<uint32_t>(kMinPayload, sizes[i % 9]));
		for (int retry = 0; rc == EAGAIN && retry < 100; ++retry)
		{
			usleep(1000);
			rc = net.send(static_cast<uint64_t>(i), std::max<uint32_t>(kMinPayload, sizes[i % 9]));
		}
		if (!rc)
			++sent;
		usleep(2000);
	}
	std::printf("edge_sent=%ld\n", sent);
	return 0;
}

int run_edge_recv(const Opts& opts)
{
	g_port				= static_cast<uint16_t>(opts.num("--port", "9000"));
	const long count	= opts.num("--count", "90");
	const long seconds	= opts.num("--seconds", "30");
	Udp		   net;
	if (!net.up(static_cast<size_t>(count), "0.0.0.0"))
		return 1;
	std::printf("ready\n");
	std::fflush(stdout);
	const uint64_t end = now_ms() + static_cast<uint64_t>(seconds) * 1000;
	uint64_t	   last = now_ms();
	while (now_ms() < end && net.received < static_cast<uint64_t>(count))
	{
		const uint64_t before = net.received + net.corrupt;
		pollfd		   p	  = {net.rx, POLLIN, 0};
		poll(&p, 1, 100);
		net.drain();
		if (net.received + net.corrupt != before)
			last = now_ms();
		if (now_ms() - last > 5000)
			break;
	}
	uint64_t once = 0, dups = 0;
	for (long i = 0; i < count; ++i)
	{
		once += net.seen[static_cast<size_t>(i)] == 1;
		dups += net.seen[static_cast<size_t>(i)] > 1;
	}
	std::printf("edge_received=%llu edge_once=%llu edge_duplicates=%llu edge_corrupt=%llu\n", static_cast<unsigned long long>(net.received), static_cast<unsigned long long>(once),
				static_cast<unsigned long long>(dups), static_cast<unsigned long long>(net.corrupt));
	return 0;
}
}  // namespace

int run_stress(const std::vector<std::string>& arguments)
{
	if (arguments.empty())
	{
		std::fprintf(stderr, "usage: swbench stress teardown|chains|churn|limits|cycle|edge-send|edge-recv ... (see stress.cc)\n");
		return 2;
	}
	Opts opts;
	opts.v = std::vector<std::string>(arguments.begin() + 1, arguments.end());
	g_inject_failures = std::getenv("SWB_FAIL") && std::strcmp(std::getenv("SWB_FAIL"), "0") != 0;
	g_port			  = static_cast<uint16_t>(opts.num("--port", "9000"));
	const std::string& command = arguments[0];
	if (command == "teardown")
		return run_teardown(opts);
	if (command == "chains")
		return run_chains(opts);
	if (command == "churn")
		return run_churn(opts);
	if (command == "limits")
		return run_limits(opts);
	if (command == "cycle")
		return run_cycle(opts);
	if (command == "edge-send")
		return run_edge_send(opts);
	if (command == "edge-recv")
		return run_edge_recv(opts);
	std::fprintf(stderr, "stress: unknown scenario %s\n", command.c_str());
	return 2;
}

void stress_fail_this_thread()
{
	fail_this_thread();
}
