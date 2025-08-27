#include <sys/param.h>    // General system parameters and constants
#include <sys/module.h>   // Module subsystem functions (load/unload)
#include <sys/kernel.h>   // Kernel structures and macros
#include <sys/systm.h>    // Kernel printf/uprintf functions

#include <sys/cdefs.h>    // Compiler-dependent definitions
#include <net/pfil.h>     // Packet filter framework

#include <netinet/in.h>   // Internet address family definitions
#include <netinet/ip.h>   // IP protocol definitions and structures
#include <netinet/ip_var.h> // IP protocol variables and functions
                            
#include <netinet/tcp.h>  // TCP protocol definitions and structures
                           
#include <sys/mbuf.h>     // Memory buffer management for network packets

unsigned long long int total_pkt_dropped = 0;
unsigned long long int total_pkt_size_dropped = 0;

static pfil_return_t 
lkm_chkpkt(pfil_packet_t pkt, struct ifnet *ifp, int flags, void *ruleset __unused, struct inpcb *inp) {
  struct ip *ip;  // IP header pointer
  struct mbuf **mp = pkt.m;
  struct mbuf *m;

  struct tcphdr *th;
  unsigned int ip_len;
  unsigned int ip_hlen;
  unsigned int tcp_hlen;
  char *tcp_data;
  unsigned int tcp_data_size;

  const char host[] = "Host:";
  // String is not terminated by '\0'
  const unsigned int host_len = strlen(host) - 1;
 
  // Domain to block
  const char block_domain[] = "blocking.com";
  // String is not terminated by '\0'
  const unsigned int block_domain_len = strlen(block_domain);

  if (mp == NULL || *mp == NULL) {
    printf("lkm_chkpkt: Invalid mbuf pointer\n");
    return PFIL_PASS;
  }

  m = *mp;

  // Pull up the IP header if it's fragmented across mbufs
  if (m->m_len < sizeof(struct ip)) {
    m = m_pullup(m, sizeof(struct ip));
    if (m == NULL) {
      printf("lkm_netfilter: Failed to pullup IP header\n");
      *mp = NULL;  // Update the original mbuf pointer
      return PFIL_CONSUMED;
    }
    *mp = m;
  }

  // Get IP header from mbuf data
  ip = mtod(m, struct ip *);

  // Validate IP header
  if (ip->ip_v != IPVERSION) {
    printf("lkm_netfilter: Invalid IP version: %d\n", ip->ip_v);
    return PFIL_PASS;
  }

  // Only analyze TCP packets
  if (ip -> ip_p != IPPROTO_TCP)
    return PFIL_PASS;

  // Get IP Packet and Header Len
  ip_len = ntohs(ip -> ip_len);
  ip_hlen = ip -> ip_hl * 4;

  if (ip_len < ip_hlen + sizeof(struct tcphdr))
    return PFIL_PASS;

  // Pull up TCP headers
  if (m->m_len < ip_hlen + sizeof(struct tcphdr)) {
    m = m_pullup(m, ip_hlen + sizeof(struct tcphdr));
    if (m == NULL) {
      printf("lkm_netfilter: Failed to pullup TCP header\n");
      *mp = m;
      return PFIL_CONSUMED;
    }
    *mp = m;
    ip = mtod(m, struct ip *);
  }

  // Get TCP header
  th = (struct tcphdr*)((char *)ip + ip_hlen);
  tcp_hlen = th -> th_off * 4;

  // Check if there's any TCP payload data
  if (ip_len <= ip_hlen + tcp_hlen)
    return PFIL_PASS;

  // Parse the HTTP Packet   
  tcp_data = (char*)th + tcp_hlen;

  tcp_data_size = ip_len - (ip_hlen + tcp_hlen);

  // For debug -- Remove later
  if (tcp_data_size > 0 && tcp_data_size < 1000) {
    printf("lkm_netfiler - DBG: TCP DATA: %50s\n", tcp_data); 
  }

  // Search for "Host:" 
  for (int i = 0; i < tcp_data_size; i += 1) {
    // check if "Host:" string is found
    if (strncmp(tcp_data + i, host, host_len) == 0) {
      for (int j = i + host_len; j < tcp_data_size; j += 1) {
        if (tcp_data[j] == '\r' || tcp_data[j] == '\n') {
          break;
        }
        // Check if blocked domain is found in Host header value
        if (strncmp(tcp_data + j, block_domain, block_domain_len) == 0) {
          // Drop the packet and update the counters
          total_pkt_dropped += 1;
          total_pkt_size_dropped += ip_len;
          printf("Total Packet Dropped: %llu, Total Packet Size Dropped: %llu (bytes)\n", total_pkt_dropped, total_pkt_size_dropped); 
          return PFIL_DROPPED;
        }
      }
      break;
    }
  }

  printf("Packet is Passed\n");

  // Return PFIL_PASS to allow packet through
  // Change to PFIL_DROPPED to drop packets
  return PFIL_PASS;
}

// pfil framework structures for hook registration
struct pfil_hook_args pha;  // Hook arguments structure
struct pfil_link_args pla;  // Link arguments structure
pfil_hook_t lkm_netfilter_hook = NULL; // Hook handle, initialized to NULL

static int
init_lkm_netfilter(void) {
  // Configure hook parameters
  pha.pa_version = PFIL_VERSION;      // pfil framework version
  pha.pa_flags = PFIL_IN;             // Process incoming packets only
  pha.pa_type = PFIL_TYPE_IP4;        // IPv4 packets only
  pha.pa_func = lkm_chkpkt;           // Our packet inspection function
  pha.pa_ruleset = NULL;              // No ruleset (not used)
  pha.pa_modname = "lkm_netfilter";   // Module name for identification
  pha.pa_rulname = "default-in";      // Rule name for identification

  // Register the hook with pfil framework
  lkm_netfilter_hook = pfil_add_hook(&pha);
  if (lkm_netfilter_hook == NULL) {
    printf("pfil_add_hook: Failed to add hook\n");
    return ENOMEM; // Out of memory error
  }

  // Configure link parameters to attach hook to IPv4 input chain
  pla.pa_version = PFIL_VERSION;                        // pfil framework version
  pla.pa_flags = PFIL_IN | PFIL_HEADPTR | PFIL_HOOKPTR; // Input direction, use pointers
  pla.pa_head = V_inet_pfil_head;                       // IPv4 pfil head (input chain)
  pla.pa_hook = lkm_netfilter_hook;                     // Our registered hook

  // Link the hook to the processing chain
  int err = pfil_link(&pla);
  if (err) {
    // Clean up the hook if linking fails
    pfil_remove_hook(lkm_netfilter_hook);
    lkm_netfilter_hook = NULL;
    printf("pfil_link: Failed to link hook, error: %d\n", err);
    return err;
  }
  
  printf("lkm_netfilter: Successfully initialized packet filter\n");
  return 0; // Success
}

static int
deinit_lkm_netfilter(void) {
  if (lkm_netfilter_hook != NULL) {
    pfil_remove_hook(lkm_netfilter_hook); 
    lkm_netfilter_hook = NULL;
  }
  printf("lkm_netfilter: Cleanup completed - dropped %llu packets (%llu bytes total)\n", total_pkt_dropped, total_pkt_size_dropped);
  return 0;
} 

/*
 * Module event handler - called when module is loaded/unloaded
 * 
 * This is the entry point for module lifecycle management.
 * FreeBSD calls this function with different event_type values
 * when the module is loaded, unloaded, etc.
 */
static int 
lkm_netfilter_load_handler(struct module *module, int event_type, void *arg) {
  int ret = 0;

	switch (event_type) {
		case MOD_LOAD:
			printf("Loading: lkm_netfilter_load_handler\n");
      ret = init_lkm_netfilter();
      if (ret == 0) {
        printf("Loaded: lkm_netfilter_load_handler\n");
      } 
      else {
        printf("Failed to load lkm_netfilter module: error %d\n", ret);
      }
			break;
		case MOD_UNLOAD:
			printf("Unloading: lkm_netfilter_load_handler\n");
      ret = deinit_lkm_netfilter();
      if (ret == 0) {
        printf("UnLoaded: lkm_netfilter_load_handler\n");
      }
      else {
        printf("Failed to unload lkm_netfilter module: error %d\n", ret);
      }
			break;
		default:
			ret = EOPNOTSUPP;
	}

	return (ret);
}

/*
 * Module metadata structure
 * Defines module name and event handler function
 */
static moduledata_t lkm_data = {
	.name = "lkm_netfilter",                    // Module name
	.evhand = lkm_netfilter_load_handler,       // Event handler function
};

/*
 * Module declaration macro
 * Registers this module with the FreeBSD kernel module system
 * 
 * Parameters:
 *   - Module handler name
 *   - Module data structure  
 *   - Subsystem (SI_SUB_DRIVERS - driver subsystem)
 *   - Order (SI_ORDER_MIDDLE - middle priority)
 */
DECLARE_MODULE(lkm_netfilter_load_handler, lkm_data, SI_SUB_DRIVERS, SI_ORDER_MIDDLE);
