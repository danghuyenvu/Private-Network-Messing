#pragma once

#ifndef UTILS_H
#define UTILS_H
#include <iostream>
#include <net/ethernet.h>
#include <netinet/in.h>
#include <net/if_dl.h>
#include <ifaddrs.h>
#include <fcntl.h>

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

void print_mac(const u_char* mac, FILE* fd = stdout);

void print_ip(uint32_t ip, FILE* fd = stdout);

u_char *get_host_MAC(const char* if_name);

/* Get the host IP and subnet mask for a given interface */
int get_host_and_subnet(const char* interface_name, uint32_t& subnet_mask, uint32_t& host_ip);

/*Get a bpf machine that is free to use*/
int open_bpf_device(int option=O_RDWR);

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

#endif