#include "filter_program.h"

#include <sys/ioctl.h>

#include <algorithm>
#include <map>

#include "../linux_shared/filter_compiler.h"

namespace lindivertf {
namespace {
	lindivert_insn test(uint16_t op, uint16_t src, uint32_t a, uint32_t b = 0)
	{
		lindivert_insn insn = {};
		insn.op			= op;
		insn.src		= src;
		insn.a			= a;
		insn.b			= b;
		return insn;
	}

	uint16_t port_source(const linux_shared::Match& match)
	{
		const bool tcp = match.transport == linux_shared::Transport::tcp;
		const bool src = match.endpoint == linux_shared::Endpoint::source;
		return tcp ? (src ? LINDIVERT_SRC_TCP_SPORT : LINDIVERT_SRC_TCP_DPORT) : (src ? LINDIVERT_SRC_UDP_SPORT : LINDIVERT_SRC_UDP_DPORT);
	}

	uint32_t layer_of(linux_shared::Hook hook)
	{
		switch (hook)
		{
			case linux_shared::Hook::input:
				return LINDIVERT_OPEN_LOCAL_IN;
			case linux_shared::Hook::output:
				return LINDIVERT_OPEN_LOCAL_OUT;
			case linux_shared::Hook::forward:
				return LINDIVERT_OPEN_FORWARD;
		}
		return 0;
	}

	// The netfilter hook numbers (NF_INET_*) that the kernel puts in the program's context
	uint32_t hook_number(linux_shared::Hook hook)
	{
		switch (hook)
		{
			case linux_shared::Hook::input:
				return 1;
			case linux_shared::Hook::forward:
				return 2;
			case linux_shared::Hook::output:
				return 3;
		}
		return 0;
	}
}  // namespace

bool compile_program(const std::string& filter, Program& out, std::string& error, uint32_t& position, bool forward, bool include_forward)
{
	std::vector<linux_shared::CompiledRule> rules;
	if (!linux_shared::compile_filter(filter, forward, rules, error, position, include_forward))
		return false;

	uint32_t layers = 0;
	for (const linux_shared::CompiledRule& rule : rules)
		layers |= layer_of(rule.hook);
	// A program that serves one hook needs no test for it
	const bool tag_hooks = __builtin_popcount(layers) > 1;

	Program program;
	program.layers = layers;
	std::map<std::vector<uint32_t>, uint32_t> address_sets;
	for (const linux_shared::CompiledRule& rule : rules)
	{
		const size_t first = program.insns.size();
		if (tag_hooks)
			program.insns.push_back(test(LINDIVERT_OP_EQ, LINDIVERT_SRC_HOOK, hook_number(rule.hook)));
		for (const linux_shared::Match& match : rule.matches)
		{
			switch (match.kind)
			{
				case linux_shared::MatchKind::nfproto_ipv4:
					break;	// every packet of the IPv4 hook is IPv4; the VM fails every field test of anything else
				case linux_shared::MatchKind::ip_protocol:
					program.insns.push_back(test(match.negated ? LINDIVERT_OP_NE : LINDIVERT_OP_EQ,
												 LINDIVERT_SRC_IP_PROTO,
												 match.transport == linux_shared::Transport::tcp ? 6 : 17));
					break;
				case linux_shared::MatchKind::tcp_flag:
					program.insns.push_back(
						test(LINDIVERT_OP_MASK_EQ, LINDIVERT_SRC_TCP_FLAGS, match.tcp_flag, match.negated ? 0 : match.tcp_flag));
					break;
				case linux_shared::MatchKind::ip_addr:
					{
						const uint16_t		  src = match.endpoint == linux_shared::Endpoint::source ? LINDIVERT_SRC_IP_SRC : LINDIVERT_SRC_IP_DST;
						std::vector<uint32_t> addrs = match.addrs;
						std::sort(addrs.begin(), addrs.end());
						addrs.erase(std::unique(addrs.begin(), addrs.end()), addrs.end());
						if (addrs.size() == 1)
						{
							program.insns.push_back(test(match.negated ? LINDIVERT_OP_NE : LINDIVERT_OP_EQ, src, addrs.front()));
							break;
						}
						if (addrs.size() > LINDIVERT_MAX_SET_ELEMS)
						{
							error	 = "address list is too long for the kernel filter (more than " + std::to_string(LINDIVERT_MAX_SET_ELEMS) +
									   " addresses)";
							position = 0;
							return false;
						}
						auto found = address_sets.find(addrs);
						if (found == address_sets.end())
						{
							if (program.sets.size() >= LINDIVERT_MAX_SETS)
							{
								error	 = "filter has too many different address lists for the kernel filter (more than " +
										   std::to_string(LINDIVERT_MAX_SETS) + ")";
								position = 0;
								return false;
							}
							found = address_sets.emplace(addrs, static_cast<uint32_t>(program.sets.size())).first;
							program.sets.push_back({LINDIVERT_SET_IPV4, addrs});
						}
						program.insns.push_back(test(match.negated ? LINDIVERT_OP_NOT_IN_SET : LINDIVERT_OP_IN_SET, src, found->second));
						break;
					}
				case linux_shared::MatchKind::port:
					program.insns.push_back(test(match.negated ? LINDIVERT_OP_NE : LINDIVERT_OP_EQ, port_source(match), match.port));
					break;
				case linux_shared::MatchKind::interface:
					program.insns.push_back(test(match.negated ? LINDIVERT_OP_NE : LINDIVERT_OP_EQ,
												 match.output ? LINDIVERT_SRC_OUT_IFINDEX : LINDIVERT_SRC_IN_IFINDEX,
												 match.index));
					break;
			}
		}
		program.insns.push_back(lindivert_insn{LINDIVERT_OP_ACCEPT, 0, 0, 0, 0, 0});
		// A failing test of this clause continues with the next clause
		const uint16_t next = static_cast<uint16_t>(std::min<size_t>(program.insns.size(), 0xFFFF));
		for (size_t index = first; index + 1 < program.insns.size(); ++index)
			program.insns[index].fail = next;
		if (program.insns.size() > LINDIVERT_MAX_INSNS)
		{
			error	 = "filter is too complex for the kernel filter (more than " + std::to_string(LINDIVERT_MAX_INSNS) + " instructions)";
			position = 0;
			return false;
		}
	}
	out = std::move(program);
	return true;
}

std::vector<lindivert_vm_set> vm_sets(const Program& program)
{
	std::vector<lindivert_vm_set> sets;
	for (const SetData& set : program.sets)
	{
		const uint32_t per_element = set.kind == LINDIVERT_SET_PORTS ? 2 : 1;
		sets.push_back({set.kind, static_cast<uint32_t>(set.elems.size() / per_element), set.elems.data()});
	}
	return sets;
}

int install_program(int fd, const Program& program)
{
	std::vector<lindivert_set_desc> descs;
	for (const SetData& set : program.sets)
	{
		lindivert_set_desc desc = {};
		desc.kind = set.kind;
		desc.n = static_cast<__u32>(set.elems.size() / (set.kind == LINDIVERT_SET_PORTS ? 2 : 1));
		desc.elems = static_cast<__u64>(reinterpret_cast<uintptr_t>(set.elems.data()));
		descs.push_back(desc);
	}
	lindivert_program_args args = {};
	args.insns = static_cast<__u64>(reinterpret_cast<uintptr_t>(program.insns.data()));
	args.n_insns = static_cast<__u32>(program.insns.size());
	args.n_sets = static_cast<__u32>(descs.size());
	args.sets = static_cast<__u64>(reinterpret_cast<uintptr_t>(descs.data()));
	return ioctl(fd, LINDIVERT_IOC_SET_PROGRAM, &args);
}

std::string verify_program(const Program& program)
{
	if (program.sets.size() > LINDIVERT_MAX_SETS)
		return "too many sets";
	uint64_t total = 0;
	for (const SetData& set : program.sets)
	{
		const size_t per_element = set.kind == LINDIVERT_SET_PORTS ? 2 : 1;
		if (set.elems.size() % per_element != 0)
			return "a port set needs pairs";
		total += set.elems.size();
		if (lindivert_vm_verify_set(set.kind, static_cast<uint32_t>(set.elems.size() / per_element), set.elems.data()) != 0)
			return "a set is not sorted, has duplicates or overlapping ranges";
	}
	if (total > LINDIVERT_MAX_TOTAL_ELEMS)
		return "the sets are too large together";
	const std::vector<lindivert_vm_set> sets = vm_sets(program);
	if (lindivert_vm_verify(program.insns.data(),
						static_cast<uint32_t>(program.insns.size()),
						sets.data(),
						static_cast<uint32_t>(sets.size())) != 0)
		return "the program was refused by the verifier";
	return "";
}

}  // namespace lindivertf
