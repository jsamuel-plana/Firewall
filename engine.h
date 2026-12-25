#ifndef ENGINE_H
#define ENGINE_H


/* the kernel space and the user space has
 * to agree on a matching structure that would
 * help to match ip addresses to cidr blocks
 * (i)  prefix_len : holds the cidr block number
 * (ii) key: holds the ip address associated
 */

struct lpm_trie_key {
	__u32 prefix_len;
	__u32 address;
};

/* here we specify what the declaration of the 
 * block value would be in association with the
 * lpm_trie_key value. it could be something like this
 * key : lpm_trie_key
 * val : block_value
 */
typedef __u8 block_value

#endif
