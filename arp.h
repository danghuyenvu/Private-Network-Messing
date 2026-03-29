#ifndef ARP_H
#define ARP_H

#include <iostream>
#include <sys/socket.h>
#include <unistd.h>
#include <cstring>
#include <net/bpf.h>
#include <arpa/inet.h>
#include <sys/ioctl.h>
#include <fcntl.h>
#include <pthread.h>

#include "utils.h"

typedef unsigned char u_char;
typedef unsigned short u_short;

struct run_option{
    int num_packet = 1;
    bool save = false;
    char file[100];
    float interval = 0.5;
    char interface[10] = "en0";
    int timeout = 1;
};

struct worker_args{
    int fd;
    char interface[10];
    float interval = 0.5;
    int num_packet = 1;
    int timeout = 1;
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
bool running = true, verbose = false;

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

/* Send an ARP packet through the specified file descriptor */
int send_arp(int fd, 
    const u_char* dest_mac, 
    const u_char* src_mac, 
    uint16_t eth_type, 
    const ARP_Payload& arp_payload
);

/* Capture ARP responses on the specified interface towards this machine */
int capture_arp_respond(void* args);

/* broadcast ARP request on given interface */
int send_arp(int fd, char* interface, int num_packet, int interval);

/* Scan for hosts in the same subnet as this machine on current interface */
int host_discovery(run_option flags);

void* recv_worker(void *args);

void* send_worker(void *args);

#endif 