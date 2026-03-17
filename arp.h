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
    unsigned char mac[6];
    uint32_t ip;
};

struct ARP_Table {
    struct ARP_Entries* head;
    uint32_t size;
};

struct Frame {
    unsigned char* data;
    size_t length;
};

struct ARP_Payload{
    uint16_t htype;
    uint16_t ptype;
    uint8_t hlen;
    uint8_t plen;
    uint16_t oper;
    unsigned char sha[6];
    unsigned char spa[4];
    unsigned char tha[6];
    unsigned char tpa[4];
};

/*---------------------------*/

struct ARP_Table arp_table = {nullptr, 0};
time_t last_packet_time = 0;
bool running = true;

pthread_mutex_t arp_table_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t running_mutex = PTHREAD_MUTEX_INITIALIZER;

/*---------------------------*/

void print_mac(const unsigned char* mac, FILE* fd = stdout);

void print_ip(uint32_t ip, FILE* fd = stdout);

unsigned char *get_host_MAC(const char* if_name);

struct Frame* make_frame(
    const unsigned char* dest_mac, 
    const unsigned char* src_mac, 
    uint16_t eth_type, 
    const unsigned char* payload, 
    size_t payload_len
);

/* Get the host IP and subnet mask for a given interface */
int get_host_and_subnet(const char* interface_name, uint32_t& subnet_mask, uint32_t& host_ip);

/* Send an ARP packet through the specified file descriptor */
int send_arp(int fd, 
    const unsigned char* dest_mac, 
    const unsigned char* src_mac, 
    uint16_t eth_type, 
    const ARP_Payload& arp_payload
);

/* Capture ARP responses on the specified interface towards this machine */
int capture_arp_respond(void* args);

/* Scan for hosts in the same subnet as this machine on current interface */
int host_discovery(run_option flags);

/*Get a bpf machine that is free to use*/
int open_bpf_device(int option=O_RDWR);

void* recv_worker(void *args);

void* send_worker(void *args);

#endif 