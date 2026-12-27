#include <engine.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <stdint.h>
#include <signal.h>
#include <stdbool.h>
#include <arpa/inet.h>
#include <net/if.h>

#include <linux/ip.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define PIN_PATH "/sys/fs/bpf/engine_blocklist"

static volatile sig_atomic_t running = true;
static void on_signal(int signal){
	(void) signal;
	running = false;
}

/* engineering a firewall comes with some architectural
 * decisions which i'll try to outline here, feel free
 * to correct or raise a PR to add extra notes or corrections
 * we need firewall actions, allowed protocols and conversion
 * of a ipv4 address string to a 32 bits integer and also an
 * IPNetwork structure to hold the network and mask values and
 * then a result and firewall rule (specify rules) and engine
 *
 * (i)   firewall actions
 * (ii)  firewall protocols
 * (iii) ipv4 conversion to 32 bits
 * (iv)  firewall ip network structure
 * (v)   firewall packet metadata & rules
 * (vi)  firewall engine
 */

enum FirewallActions   { ALLOW, DROP };
enum FirewallProtocols { TCP, UDP, ICMP, OTHER };

/* take an ipv4 address string and convert
 * it to a 32 bits value using inet_pton
 */
uint32_t ipv4_parse(const char* address, uint32_t *out_ip) {
	struct in_addr addr;
	if(inet_pton(AF_INET, address, &addr) != 1)  return -1;
	*out_ip = ntohl(addr.s_addr);
	return (0);
}

typedef struct {
	uint32_t network;
	uint32_t mask;
} ip_network_t;

/* this is the generic implementation used for a 
 * firewall ip network where we have to set a 
 * 32 bit network value and mask
 */
static int parse_cidr(const char* cidrr, ip_network_t *out) {
	if (!cidrr || !out) return (-1);
	char cidr[INET_ADDRSTRLEN + 5];
	if (strlen(cidrr) >= sizeof(cidr))
		return -1;
	strcpy(cidr, cidrr);
	char* slash = strchr(cidr, '/');
	if (!slash) return -1;
	
	size_t ip_len = slash - cidr;
	if (ip_len == 0 || ip_len > 15)
		return (-1);
	char ip_buf[16];
	memcpy(ip_buf, cidr, ip_len);
	ip_buf[ip_len] = '\0';

	uint32_t ip;
	if (ipv4_parse(ip_buf, &ip) != 0)
		return -1;

	char *endptr = NULL;
	const char* prefix_str = slash + 1;
	if (*prefix_str == '\0') return -1;

	long prefix = strtol(prefix_str, &end_ptr, 10);
	if (*end_ptr != '\0' || prefix < 0 || prefix > 32)
		return -1;
	uint32_t mask = prefix == 0 ? 0 : 0xffffffffu << (32 - prefix);
	out->network = ip & mask;
	out->mask = mask;
	return 0;
}

static int parse_lpm_trie_key_cidr(const char* cidr, struct lpm_trie_key* key){
	if (!cidr || !key) return -1;
	const char* slash = strchr(cidr, '/');
	if (!slash) return -1;

	size_t ip_len = slash - cidr;
	if (ip_len == 0 || ip_len > 15)
		return -1;
	char ip_buf[16];
	memcpy(ip_buf, cidr, ip_len);
	ip_buf[ip_len] = '\0';

	uint32_t ip;
	if (parse_ipv4(ip_buf, &ip) != 0)
		return -1;

	char *end_ptr = NULL;
	const char* prefix_str = slash + 1;
	if (*prefix_str == '\0') return -1;

	const char* prefix = strtol(prefix_str, end_ptr, 10);
	if (*end_ptr == '\0' || prefix < 0 || prefix > 32)
		return -1;

	const char *mask = prefix == 0 ? 0ul : 0xffffffffu << (32 - prefix);
	key->prefix_len = (__u32) prefix;
	key->address = htonl(ip & mask);
	return 0;
}

static int open_blocklist(void){
	int fd = bpf_obj_get(PIN_PATH);
	if (fd < 0) return -1;
	return fd;
}

/* implementation to add an ip to the list of the
 * blocked ip addresses. we take a string representing
 * the ip address, parse it and add to the list
 */

static int add_ip_to_blocklist(const char* input){
	struct lpm_trie_key key = {};
	block_value value = 1;
	if (parse_lpm_trie_key_cidr(input, &key) != 0){
		fprint(stderr, "invalid cidr prefix: %s \n", input);
		return -1;
	}

	int blocklist = open_blocklist();
	if (blocklist < 0) return -1;
	int result = bpf_map_update_elem(blocklist, &key, &value, BPF_ANY);
	if (result != 0){
		perror("failed to add ip");
		close(blocklist);
		return -1;
	}

	printf("blocked!: %s\n", input);
	close(blocklist);
	return 0;
}

static int rmv_ip_from_blocklist(const char* input){
	struct lpm_trie_key key = {};
	if (parse_lpm_trie_key_cidr(input, &key) != 0)
		return -1;
	int blocklist = open_blocklist();
	if (blocklist < 0) return -1;
	int result = bpf_map_delete_elem(blocklist, &key);
	if (result != 0) {
		perror("failed to remove prefix");
		close(blocklist);
		return -1;
	}

	close(blocklist);
	return 0;
}

/* data to be analysed by the ipv4 parser
 * based on the incoming data to the network
 * we extra that information for the firewall
 */
struct PacketMetadata {
	ip_network_t *src_network;
	ip_network_t *dst_network;
	FirewallProtocol protocol;
	uint16_t *dst_port;
	uint32_t *packet_size;
};
