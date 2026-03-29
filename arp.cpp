/*
    arp.cpp
    Purpose: scan current network for active hosts using arp request

*/
#include "arp.h"

int send_arp(int fd, 
    const u_char* dest_mac, 
    const u_char* src_mac, 
    uint16_t eth_type, 
    const ARP_Payload& arp_payload
) {
    struct Frame* frame = make_frame(dest_mac, src_mac, eth_type, reinterpret_cast<const u_char*>(&arp_payload), sizeof(arp_payload));
    ssize_t bytes_written = write(fd, frame->data, frame->length);
    if (bytes_written < 0) {
        perror("write");
        delete[] frame->data;
        delete frame;
        return -1;
    }
    delete[] frame->data;
    delete frame;
    return 0;
}

int capture_arp_respond(void* args) {
    char interface_name[10];
    int fd = ((worker_args*)args)->fd;
    strncpy(interface_name, ((worker_args*)args)->interface, sizeof(interface_name));
    struct ifreq ifr;
    strncpy(ifr.ifr_name, interface_name, sizeof(ifr.ifr_name));
    if (ioctl(fd, BIOCSETIF, &ifr) < 0) {
        perror("BIOCSETIF");
        exit(1);
    }

    char buffer[4096];

    u_int yes = 1;
    if (ioctl(fd, BIOCIMMEDIATE, &yes) < 0) {
        perror("BIOCIMMEDIATE");
        exit(1);
    }

    u_int promisc = 1;
    if (ioctl(fd, BIOCPROMISC, &promisc) < 0) {
        perror("BIOCPROMISC");
        exit(1);
    }

    //filter machine for ARP packets
    filter.bf_len = sizeof(arp_filter) / sizeof(arp_filter[0]);
    filter.bf_insns = arp_filter;
    if (ioctl(fd, BIOCSETF, &filter) < 0) {
        perror("BIOCSETF");
        exit(1);
    }

    ssize_t bytesRead;
    while ((bytesRead = read(fd, buffer, sizeof(buffer))) > 0) {
        bpf_hdr* bpfHeader = reinterpret_cast<bpf_hdr*>(buffer);
        ssize_t offset = bpfHeader->bh_hdrlen;
        u_char* packetData = reinterpret_cast<u_char*>(buffer + offset);
        ssize_t payload_offset = 14; //default payload offset without VLAN
        if (static_cast<u_char>(packetData[12]) == 0x81 && static_cast<u_char>(packetData[13]) == 0x00) {
            payload_offset = 18; //payload offset with VLAN tag
        }
        
        u_char dst_mac[6];
        u_char* host_mac = get_host_MAC(interface_name);
        memcpy((u_char*)dst_mac, &packetData[0], 6);
        if (memcmp(dst_mac, host_mac, 6) != 0) {
            //Filter out packets not meant for this host (future TODO: can implement this straight in the bpf filter machine)
            goto endcondition_check;
        }

        if (static_cast<u_char>(packetData[payload_offset + 7]) == 0x01) {
            //TODO: gonna be filtered out in bpf filter machine
            goto endcondition_check;
        } else if (static_cast<u_char>(packetData[payload_offset + 7]) == 0x02) {
            //Mapping out the sender IP and MAC address
            u_char sender_mac[6];
            memcpy(sender_mac, &packetData[payload_offset + 8], 6);
            u_char sender_ip[4];
            memcpy(sender_ip, &packetData[payload_offset + 14], 4);
            uint32_t sender_ip_int = (static_cast<uint32_t>(sender_ip[0]) << 24) |
                                   (static_cast<uint32_t>(sender_ip[1]) << 16) |
                                   (static_cast<uint32_t>(sender_ip[2]) << 8)  |
                                   (static_cast<uint32_t>(sender_ip[3]));

            if (pthread_mutex_lock(&arp_table_mutex) != 0) {
                perror("pthread_mutex_lock");
                exit(1);
            }
            if (arp_table.size == 0){
                struct ARP_Entries* new_entry = new ARP_Entries;
                memcpy(new_entry->mac, sender_mac, 6);
                new_entry->ip = sender_ip_int;
                new_entry->next = nullptr;
                arp_table.head = new_entry;
                arp_table.size += 1;
            } else {
                struct ARP_Entries* current = arp_table.head;
                bool found = false;
                while (current != nullptr) {
                    if (current->ip == sender_ip_int && memcmp(sender_mac, current->mac, sizeof(sender_mac)) == 0) {
                        found = true;
                        break;
                    }
                    current = current->next;
                }
                if (!found) {
                    struct ARP_Entries* new_entry = new ARP_Entries;
                    memcpy(new_entry->mac, sender_mac, 6);
                    new_entry->ip = sender_ip_int;
                    new_entry->next = arp_table.head;
                    arp_table.head = new_entry;
                    arp_table.size += 1;
                }
            }
            if (pthread_mutex_unlock(&arp_table_mutex) != 0) {
                perror("pthread_mutex_unlock");
                exit(1);
            }
        }

        endcondition_check:
        if (pthread_mutex_lock(&running_mutex) != 0) {
            perror("pthread_mutex_lock");
            exit(1);
        }
        if (!running){
            printf("Stopping receiver thread.\n");
            if (pthread_mutex_unlock(&running_mutex) != 0) {
                perror("pthread_mutex_unlock");
                exit(1);
            }
            break;
        }
        if (pthread_mutex_unlock(&running_mutex) != 0) {
            perror("pthread_mutex_unlock");
            exit(1);
        }
    }

    printf("\n");
    return 0;
}

int send_arp(int fd, char* interface, int num_packet, int interval){
    struct ifreq ifr;
    strncpy(ifr.ifr_name, interface, sizeof(ifr.ifr_name));
    if (ioctl(fd, BIOCSETIF, &ifr) < 0) {
        perror("BIOCSETIF");
        return -1;
    }

    u_char* src_mac = get_host_MAC(interface);
    if (src_mac == nullptr) {
        std::cerr << "Failed to get source MAC address." << std::endl;
        close(fd);
        return -1;
    }
    if (verbose){
        printf(" - Current host's MAC: %s\n", src_mac);
    }

    u_char dest_mac[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff}; // Broadcast MAC

    uint32_t subnet, host_ip;
    if (get_host_and_subnet(interface, subnet, host_ip) == -1) {
        std::cerr << "Failed to get host and subnet information." << std::endl;
        close(fd);
        return -1;
    }
    if (verbose){
        printf(" - Host's internet address: ");
        print_ip(host_ip);
        printf(" - SUbnet mask: ");
        print_ip(subnet);
    }

    while (num_packet > 0) {
        for (uint32_t ip = (host_ip & subnet) + 1; ip < (host_ip | ~subnet); ++ip) {
            if (ip == host_ip) {
                continue;
            }

            ARP_Payload arp_request;
            arp_request.htype = htons(1); // Ethernet
            arp_request.ptype = htons(0x0800); // IPv4
            arp_request.hlen = 6; // MAC length
            arp_request.plen = 4; // IPv4 length
            arp_request.oper = htons(1); // ARP request
            memcpy(arp_request.sha, src_mac, 6);
            arp_request.spa[0] = (host_ip >> 24) & 0xFF;
            arp_request.spa[1] = (host_ip >> 16) & 0xFF;
            arp_request.spa[2] = (host_ip >> 8) & 0xFF;
            arp_request.spa[3] = host_ip & 0xFF;
            memset(arp_request.tha, 0x00, 6);
            arp_request.tpa[0] = (ip >> 24) & 0xFF;
            arp_request.tpa[1] = (ip >> 16) & 0xFF;
            arp_request.tpa[2] = (ip >> 8) & 0xFF;
            arp_request.tpa[3] = ip & 0xFF;

            if (send_arp(fd, dest_mac, src_mac, ETHERTYPE_ARP, arp_request) == -1) {
                std::cerr << "Failed to send ARP request." << std::endl;
            }
        }

        num_packet--;
        usleep(interval * 1000);
    }
    return 0;
}

void* send_worker(void *args) {
    int fd = ((worker_args*)args)->fd;
    int num_packet = ((worker_args*)args)->num_packet;
    float interval = ((worker_args*)args)->interval;
    char interface[10];
    strncpy(interface, ((worker_args*)args)->interface, sizeof(interface));
    if (send_arp(fd, interface, num_packet, interval) != 0){
        perror("Error broadcasting ARP requests");
        return NULL;
    }

    printf("Sender thread finished sending ARP requests.\n");
    sleep(((worker_args*)args)->timeout);
    if (pthread_mutex_lock(&running_mutex) != 0) {
        perror("pthread_mutex_lock");
        exit(1);
    }
    if (verbose){
        printf("Timeout reached, stop receiving packets\n");
    }
    running = false;
    if (pthread_mutex_unlock(&running_mutex) != 0) {
        perror("pthread_mutex_unlock");
        exit(1);
    }

    return NULL;
}

void* recv_worker(void *args) {
    capture_arp_respond(args);
    return NULL;
}

int host_discovery(run_option flags) {
    //divide two threads for sending and receiving ARP packets
    pthread_t sender, receiver;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    printf("Starting host discovery on interface %s...\n", flags.interface);

    //get bpf devices
    int read_fd = open_bpf_device(O_RDONLY);
    int write_fd = open_bpf_device(O_WRONLY);
    if (read_fd == -1 || write_fd == -1){
        //no free bpf available
        if (read_fd != -1) close(read_fd);
        if (write_fd != -1) close(write_fd);
        printf("Unable to open bpf device\n");
        return -1;
    }

    worker_args write_args, read_args;
    write_args.fd = write_fd;
    read_args.fd = read_fd;
    write_args.interval = flags.interval;
    write_args.timeout = flags.timeout;
    write_args.num_packet = flags.num_packet;
    read_args.num_packet = flags.num_packet;
    strncpy(write_args.interface, flags.interface, sizeof(write_args.interface));
    strncpy(read_args.interface, flags.interface, sizeof(read_args.interface));

    pthread_create(&sender, &attr, send_worker, &write_args);
    pthread_create(&receiver, &attr, recv_worker, &read_args);
    pthread_join(sender, nullptr);
    pthread_join(receiver, nullptr);

    if (flags.save){
        if (arp_table.size == 0){
            return -1;
        }
        FILE* file;
        int fd = open(flags.file, O_RDWR);
        if (fd ==-1){
            if (errno == ENOENT){
                //if currently no file, create one
                file = fopen(flags.file, "w");
                if (file == nullptr){
                    perror("fopen");
                    exit(1);
                }
            }
            else {
                perror("Open file to save failed.\n");
                exit(1);
            }
        }
        else {
            file = fdopen(fd, "w");
            if (file == nullptr){
                perror("fdopen");
                exit(1);
            }
        }

        ARP_Entries* current = arp_table.head;
        while (current != nullptr) {
            print_mac(current->mac, file);
            std::cout << " - ";
            print_ip(current->ip, file);
            current = current->next;
        }
        fclose(file);
    }
    close(read_fd);
    close(write_fd);
    return 0;
}

/*------------------------------------------------------------------------------------------------------------------------*/

int main(int argc, char* argv[]) {
    struct run_option flags;
    int ch;
    size_t index;
    while ((ch = getopt(argc, argv, "hp:s:i:I:w:v:")) != EOF){
        switch (ch) {
            case 'p':
                flags.num_packet = std::stol(optarg, &index);   //this index is the size of converted string (just use the same one to save space)
                if (index < strlen(optarg) - 1){
                    printf("Illegal number passed as argument.\n");
                    exit(1);
                }
            break;
            case 'w':
                flags.timeout = std::stol(optarg, &index);
                if (index < strlen(optarg) - 1){
                    printf("Illegal number passed as argument.\n");
                    exit(1);
                }
            break;
            case 'v':
                verbose = true;
            break;
            case 's':
                flags.save = true;
                strncpy(flags.file, optarg, sizeof(flags.file) - 1);
            break;
            case 'i':
                flags.interval = std::stof(optarg, &index);
                if (index < strlen(optarg) - 1){
                    printf("Illegal number passed as an argument.\n");
                    exit(1);
                }
            break;
            case 'I':
                strncpy(flags.interface, optarg, sizeof(flags.interface) - 1);
            break;
            case 'h':
            case '?':
            default:
                fprintf(stderr, (
                    "\nUsage:\n"
                    " arp [options] <arguments>\n"
                    "\nOptions:\n"
                    "  -h                  Show helps\n"
                    "  -p <number>         how many packets to send\n"
                    "  -w <timeout>        how long to wait for a reply (default: 1 second)\n"
                    "  -i <interval>       set interval between packets (default: 1 second)\n"
                    "  -s <filename>       save results to filename\n"
                    "  -I <interface name> Interface to use (default = en0)\n"
                ));
                exit(0);
            break;
        }
    }
    int err = host_discovery(flags);
    if (err != 0) {
        std::cerr << (err == -1 ? "No bpf device available\n" : "Host discovery failed.\n") << std::endl;
        exit(1);
    }

    if (arp_table.size == 0) {
        std::cout << "No ARP entries found." << std::endl;
        return 0;
    }
    
    // Print ARP table
    printf("Discovered %d hosts on the network:\n", arp_table.size);
    ARP_Entries* current = arp_table.head;
    while (current != nullptr) {
        print_mac(current->mac);
        std::cout << " - ";
        print_ip(current->ip);
        current = current->next;
    }

    return 0;
}