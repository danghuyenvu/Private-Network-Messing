#ifndef ICMP_H
#define ICMP_H

#include "utils.h"

/* ICMP packet */
struct ICMP {
    uint8_t ptype;
    uint8_t pcode;
    uint16_t checksum;

    u_char *data;
};

/* Perform ICMP sweep in case there are hosts that refuses to reply to ARP request */
int icmp_sweep(uint32_t ipaddr, uint32_t subnet_mask);

#endif