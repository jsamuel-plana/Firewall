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
 * (i) 	serves as the communication bridge between both spaces
 * (ii)	serves as a high speed shared database between the spaces xdp firewall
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
int engine_firewall() {}
