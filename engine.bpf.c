#include <engine.h>
#include <linux/bpf.h>
#include <bf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

/* the extended berkeley packet filter apparently
 * works with the ebpf map which is a data structure
 * shared between the kernel space and the user space
 * to hold data that can be used and implemented during
 * firewall and packet filtering deployment ...
 *
 * (i)  serves as the communication bridge between both spaces
 * (ii) serves as a high speed shared database between the spaces xdp firewall
 *
 * we also need a blocklist in order to stop malicious or unwanted traffic
 * before the malicious packet hits the linux networking stack, so we prevent
 * the cpu from doing extra work and consuming memory ...
 * (i)   DDOS attacks
 * (ii)  Botnets
 * (iii) port scanners
 */

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 4096);
	__uint(map_flags, BPF_F_NO_PREALLOC);

	__type(key, lpm_trie_key);
	__type(value, block_value);

} blocklist SEC(".maps");

/* here now, i'm implementing the core firewall rule for 
 * the kernel networking stack using xdp hooks, meanwhile
 * remember that we need to keep somethings in mind which
 * are rules that the bpf verifier would check before loading
 * our compiled ebpf bytecode for a just in time compiler to
 * machine code. some of those checks are as below ...
 * 
 * (i)  bounds checking - loops must be provably finite
 * (ii) packet pointer deference must be  < data_end 
 */


SEC("xdp")
int engine_firewall(struct xdp_md *ctx) {
	void* data = (void*)(long) ctx->data;
	void* data_end = (void*)(long) ctx->data_end;

	struct ethhdr* eth = data;

	/* performing our bounds check here first before
	 * we even try to read our ethernet header at all
	 */
	if ((void*)(eth + 1) > data_end)
		return XDP_PASS;

	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return XDP_PASS;

	struct iphdr* ip = (void*) (eth + 1);
	if ((void*)(ip + 1) > data_end)
	       return XDP_PASS;
	
	/* since we're dealing with ipv4 traffic we want to
	 * check and validate from the ipv4 specifications
	 * that the ip version is 4 and the header is > 5 bytes ..
	 */
	if (ip->version != 4 || ip->ihl < 5)
		return XDP_DROP;

	/* remember that according to the ip specification
	 * the ipv4 header is  20 bytes if there's no options
	 * and the max size of the ipv4 header size is 60 bytes with options
	 * - ihl : 4 bits
	 * - tol : 8 bits
	 */
	const __u32 ip_length = (ip->ihl * 4);
	if ((void*)ip + ip_length > data_end)
		return XDP_DROP;
	
	/* extract the source ip and construct an exact address lookup style
	 * consisting of the prefix len which is the cidr block and the addr
	 */
	struct lpm_trie_key key = {
		.prefix_len = 32,
		.addr = ip->saddr
	};
	
	/* we're checking the blocklist in this section
	 * and taking necessary measures to drop
	 * (i)  compare blocklist map to lpm_trie_key
	 * (ii) if blocked then we XDP_DROP
	 */
	block_value *blocked;
	blocked = bpf_map_lookup_elem(&blocklist, &key);
	if (blocked && *blocked == 1)
		return XDP_DROP;
	
	return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
