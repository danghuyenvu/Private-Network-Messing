#include "utils.h"

void print_mac(const u_char* mac, FILE* fd) {
    if (mac == nullptr) {
        std::cout << "MAC address is null." << std::endl;
        return;
    }
    if (fd == stdout){
        fprintf(fd, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    }
    else {
        fprintf(fd, "%02x:%02x:%02x:%02x:%02x:%02x - ", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    }
}

void print_ip(uint32_t ip, FILE* fd) {
    fprintf(fd, "%d.%d.%d.%d\n", (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF);
}

int open_bpf_device(int option){
    char dir[16];
    for (int i = 0; i < 256; i++){
        snprintf(dir, sizeof(dir), "/dev/bpf%d", i);

        int fd = open(dir, option);
        if (fd == -1){
            if (errno == ENOENT){
                //runs out of bpf device
                break;
            }
        }
        else{
            return fd;
        }
    }
    return -1;
}

u_char *get_host_MAC(const char* if_name) {
    struct ifaddrs* addrs, *ptr;
    if (getifaddrs(&addrs) == -1) {
        perror("getifaddrs");
        exit(1);
    }

    for (ptr = addrs; ptr != nullptr; ptr = ptr->ifa_next) {
        if (if_name != nullptr && strcmp(ptr->ifa_name, if_name) == 0) {
            struct sockaddr_dl* sdl = (struct sockaddr_dl*)ptr->ifa_addr;
            if (sdl->sdl_alen != 6) {
                continue;
            }
            u_char* addr = (u_char*)(LLADDR(sdl));
            u_char* mac = new u_char[6];
            memcpy(mac, addr, 6);
            freeifaddrs(addrs);
            return mac;
        }
    }
    return nullptr;
}

struct Frame* make_frame(
    const u_char* dest_mac, 
    const u_char* src_mac, 
    uint16_t eth_type, 
    const u_char* payload, 
    size_t payload_len
) {
    struct ether_header header;
    memcpy(header.ether_dhost, dest_mac, 6);
    memcpy(header.ether_shost, src_mac, 6);
    header.ether_type = htons(eth_type);

    size_t frame_len = sizeof(header) + payload_len;
    u_char* frame = new u_char[frame_len];
    memcpy(frame, &header, sizeof(header));
    memcpy(frame + sizeof(header), payload, payload_len);
    return new Frame{frame, frame_len};
}

int get_host_and_subnet(const char* interface_name, uint32_t& subnet_mask, uint32_t& host_ip) {
    struct ifaddrs* ifaddr;
    if (getifaddrs(&ifaddr) == -1) {
        perror("getifaddrs");
        exit(EXIT_FAILURE);
    }
    struct ifaddrs* ifa;
    bool found = false;
    for (ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == nullptr) continue;
        if (strcmp(ifa->ifa_name, interface_name) == 0 && ifa->ifa_addr->sa_family == AF_INET) {
            struct sockaddr_in* netmask = (struct sockaddr_in*)ifa->ifa_netmask;
            subnet_mask = ntohl(netmask->sin_addr.s_addr);
            struct sockaddr_in* addr = (struct sockaddr_in*)ifa->ifa_addr;
            host_ip = ntohl(addr->sin_addr.s_addr);
            found = true;
            break;
        }
    }
    freeifaddrs(ifaddr);
    if (!found) {
        return -1;
    }
    return 0;
}