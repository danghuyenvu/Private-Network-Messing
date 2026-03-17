#include <iostream>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <pcap/pcap.h>

void callback(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    //print some packet info
    std::cout << "Packet captured: length " << header->len << std::endl;
    std::cout << "----Timestamp: " << header->ts.tv_sec << "." << header->ts.tv_usec << std::endl;
    std::cout << "----Destination address: ";
    for (int i = 0; i < 6 && i < header->len; ++i) {
        printf("%02x ", packet[i]);
    }
    std::cout << std::endl;
    std::cout << "----Source address: ";
    for (int i = 6; i < 12 && i < header->len; ++i) {
        printf("%02x ", packet[i]);
    }
    std::cout << std::endl;
    std::cout << "----Length/Type: ";
    if (header->len >= 14) {
        printf("%0x %02x", packet[12], packet[13]);
    }
    std::cout << std::endl;
    std::cout << "-------------------------------" << std::endl;
}

int main() {
    pcap_if_t *alldevs;
    char errbuf[PCAP_ERRBUF_SIZE];
    int err = pcap_findalldevs(&alldevs, errbuf);
    if (err == -1) {
        std::cerr << "Couldn't find default device: " << errbuf << std::endl;
        return 1;
    } 
    for (pcap_if_t *d = alldevs; d != nullptr; d = d->next) {
        std::cout << "Device: " << d->name << std::endl;
        if (d->description) {
            std::cout << " Description: " << d->description << std::endl;
        }
        for (pcap_addr_t *a = d->addresses; a != nullptr; a = a->next) {
            if (a->addr && a->addr->sa_family == AF_INET) {
                struct sockaddr_in *sin = (struct sockaddr_in *)a->addr;
                std::cout << "  IP Address: " << inet_ntoa(sin->sin_addr) << std::endl;
            }
        }
    }


    //Get en0 interface
    pcap_if_t *device = nullptr;
    for (pcap_if_t *d = alldevs; d != nullptr; d = d->next) {
        if (std::string(d->name) == "en0") {
            device = d;
            break;
        }
    }
    if (device == nullptr) {
        std::cerr << "Device en0 not found." << std::endl;
        pcap_freealldevs(alldevs);
        return 1;
    }

    pcap_t *handler = pcap_create(device->name, errbuf);
    if (handler == nullptr) {
        std::cerr << "Error creating handler: " << errbuf << std::endl;
        pcap_freealldevs(alldevs);
        return 1;
    }
    else {
        std::cout << "Handler created for device: " << device->name << std::endl;
    }

    err = pcap_activate(handler);
    if (err != 0) {
        std::cerr << "Error activating handler: " << pcap_geterr(handler) << std::endl;
        pcap_close(handler);    
    }    
    else {
        std::cout << "Handler activated successfully." << std::endl;
    }

    int* dt_linklist = nullptr;
    err = pcap_list_datalinks(handler, &dt_linklist);
    if (err < 0) {
        std::cerr << "Error getting datalink types: " << pcap_geterr(handler) << std::endl;
    }
    else {
        std::cout << "Datalink types supported by the device:" << std::endl;
        for (int i = 0; i < err; ++i) {
            std::cout << " Datalink Type " << i << ": " << dt_linklist[i] << std::endl;
            std::cout << "  Description: " << pcap_datalink_val_to_name(dt_linklist[i]) << " - " 
                      << pcap_datalink_val_to_description(dt_linklist[i]) << std::endl;
        }
    }
    pcap_free_datalinks(dt_linklist);
    // err = pcap_setnonblock(handler, 1, errbuf);
    // if (err != 0) {
    //     std::cerr << "Error setting non-blocking mode: " << errbuf << std::endl;
    // } 
    // else {
    //     std::cout << "Handler set to non-blocking mode." << std::endl;
    // }

    int handler_fd = pcap_get_selectable_fd(handler);
    if (handler_fd == -1) {
        std::cerr << "Error getting selectable fd: " << pcap_geterr(handler) << std::endl;
    } 
    else {
        std::cout << "Selectable file descriptor: " << handler_fd << std::endl;
    }

    err = pcap_dispatch(handler, 10, callback, nullptr);
    if (err == -1) {
        std::cerr << "Error in pcap_dispatch: " << pcap_geterr(handler) << std::endl;
    }

    pcap_close(handler);
    pcap_freealldevs(alldevs);
    return 0;
}