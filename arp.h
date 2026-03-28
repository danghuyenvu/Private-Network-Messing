#ifndef ARP_H
#define ARP_H

#include <iostream>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <cstring>
#include <net/bpf.h>
#include <net/ethernet.h>
#include <arpa/inet.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if_dl.h>
#include <pthread.h>

typedef unsigned char u_char;
typedef unsigned short u_short;

struct run_option{
    int num_packet = 1;
    bool save = false;
    char file[100];
    float interval = 0.5;
    char interface[10] = "en0";
};

struct worker_args{
    int fd;
    char interface[10];
    float interval = 0.5;
    int num_packet = 1;
};

struct ARP_Entries {
    struct ARP_Entries* next;
    u_char mac[6];
    uint32_t ip;
};

struct ARP_Table {
    struct ARP_Entries* head;
    uint32_t size;
};

/* ICMP packet */
struct ICMP {
    uint8_t ptype;
    uint8_t pcode;
    uint16_t checksum;

    u_char *data;
};

/* Layer 2 packet */
struct Frame {
    u_char* data;
    size_t length;
};

/* Layer 3 packet */
struct Datagram {
    uint8_t ver_IHL;             //version bits and IHL bits
    uint8_t ToS;
    uint16_t tot_length;
    uint16_t identification;
    uint16_t flag_offset;        //flag bits and fragment offset
    uint8_t TTL;
    uint8_t protocol;
    uint16_t checksum;
    uint32_t source;
    uint32_t destination;

    // body
    u_char data;
};

/* Placeholder for layer 4 packets */
struct Segment {

};

struct ARP_Payload{
    uint16_t htype;
    uint16_t ptype;
    uint8_t hlen;
    uint8_t plen;
    uint16_t oper;
    u_char sha[6];
    u_char spa[4];
    u_char tha[6];
    u_char tpa[4];
};

/*---------------------------*/

struct ARP_Table arp_table = {nullptr, 0};
time_t last_packet_time = 0;
bool running = true;

pthread_mutex_t arp_table_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t running_mutex = PTHREAD_MUTEX_INITIALIZER;

// packet filter machine
struct bpf_program filter;

// instructions for filtering ARP response packet
struct bpf_insn arp_filter[] = {
    { BPF_LD | BPF_H | BPF_ABS, 0, 0, 12 },
    { BPF_JMP | BPF_JEQ | BPF_K, 4, 0, 0x0806 },
    { BPF_JMP | BPF_JEQ | BPF_K, 0, 2, 0x8100 },
    { BPF_LD | BPF_H | BPF_ABS, 0, 0, 16 },
    { BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 0x0806 },
    { BPF_RET | BPF_K, 0, 0, 0 }, 
    { BPF_RET | BPF_K, 0, 0, 0x0000ffff },
};

/*---------------------------*/

void print_mac(const u_char* mac, FILE* fd = stdout);

void print_ip(uint32_t ip, FILE* fd = stdout);

u_char *get_host_MAC(const char* if_name);

/* Layer 2 (Link layer) packet craft */
struct Frame* make_frame(
    const u_char* dest_mac, 
    const u_char* src_mac, 
    uint16_t eth_type, 
    const u_char* payload, 
    size_t payload_len
);

/* Crafting datagram (layer 3 packets) */
struct Datagram* make_datagram(
    u_char ToS,
    u_short identification,
    u_short offset,
    u_char TTL,
    u_char protocol,
    struct in_addr src,
    struct in_addr dest
);

/* placeholder for layer 4 */
struct Segment* make_segment();

/* Get the host IP and subnet mask for a given interface */
int get_host_and_subnet(const char* interface_name, uint32_t& subnet_mask, uint32_t& host_ip);

/* Send an ARP packet through the specified file descriptor */
int send_arp(int fd, 
    const u_char* dest_mac, 
    const u_char* src_mac, 
    uint16_t eth_type, 
    const ARP_Payload& arp_payload
);

/* Capture ARP responses on the specified interface towards this machine */
int capture_arp_respond(void* args);

/* Scan for hosts in the same subnet as this machine on current interface */
int host_discovery(run_option flags);

/* Perform ICMP sweep in case there are hosts that refuses to reply to ARP request */
int icmp_sweep();

/*Get a bpf machine that is free to use*/
int open_bpf_device(int option=O_RDWR);

void* recv_worker(void *args);

void* send_worker(void *args);

#endif 