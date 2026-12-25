# Firewall
Incoming packet data coming from different sources can be intercepted and filtered by a program based on the preset rules needed for the security of the system accepting the incoming data packet. firewalls are important for controlling and mitigating issues that might likely arise from threat actors through bad packet data. Architecting firewall systems come with some some design considerations such as listed below.


## Design
- [ ] Firewall actions
- [ ] Firewall protocol
- [ ] Firewall rules & engine
- [ ] Environment deployment

## Mental model
A firewall can be deployed either in the kernel space or user space depending on the system in consideration, for high performance purposes kernel space firewall evaluations are recommended and can be implemented using the eBPF/XDP libraries which are the standard for such implementations. the extended berkeley packet filter as the name implies, allows us to inject small little programs into the kernel at runtime and the express data path (xdp) attaches these programs into a network driver rx path before the linux kernel allocates a socket buffer (sk_buff) for filtering purposes.
