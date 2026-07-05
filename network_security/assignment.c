#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <pcap.h>
#include <arpa/inet.h>

#include "myheader.h"

void got_packet(u_char *args, const struct pcap_pkthdr *header,
                const u_char *packet)
{
    struct ethheader *eth = (struct ethheader *)packet;

    // Ethernet이 IP가 아니면 무시
    if (ntohs(eth->ether_type) != 0x0800)
        return;

    struct ipheader * ip = (struct ipheader *)
                           (packet + sizeof(struct ethheader)); 

    int ip_header_len = ip->iph_ihl * 4;

    struct tcpheader *tcp = (struct tcpheader *)
                            (packet + sizeof(struct ethheader)
                             + ip_header_len);

    int tcp_header_len = TH_OFF(tcp) * 4;

    const u_char *payload =
        packet +
        sizeof(struct ethheader) +
        ip_header_len +
        tcp_header_len;

    int payload_len =
        header->caplen -
        (sizeof(struct ethheader) +
         ip_header_len +
         tcp_header_len);

    printf("====================================================\n\n");

    printf("Src MAC : %02X:%02X:%02X:%02X:%02X:%02X\n",
           eth->ether_shost[0], eth->ether_shost[1],
           eth->ether_shost[2], eth->ether_shost[3],
           eth->ether_shost[4], eth->ether_shost[5]);
    printf("Dst MAC : %02X:%02X:%02X:%02X:%02X:%02X\n",
           eth->ether_dhost[0], eth->ether_dhost[1],
           eth->ether_dhost[2], eth->ether_dhost[3],
           eth->ether_dhost[4], eth->ether_dhost[5]);

    printf("Src IP   : %s\n", inet_ntoa(ip->iph_sourceip));
    printf("Dst IP   : %s\n", inet_ntoa(ip->iph_destip));

    printf("Src Port : %d\n", ntohs(tcp->tcp_sport));
    printf("Dst Port : %d\n", ntohs(tcp->tcp_dport));

    // HTTP 출력
    if (payload_len > 0 && 
      (ntohs(tcp->tcp_sport) == 80 || 
      ntohs(tcp->tcp_dport) == 80)) {
        printf("====================================================\n\n");

        printf("%.*s\n", payload_len, payload);
    }

    printf("\n");
}

int main()
{
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    char filter_exp[] = "tcp";
    bpf_u_int32 net;

    handle = pcap_open_live("eth0", BUFSIZ, 1, 1000, errbuf);

    pcap_compile(handle, &fp, filter_exp, 0, net);
    if (pcap_setfilter(handle, &fp) !=0) {
        pcap_perror(handle, "Error:");
        exit(EXIT_FAILURE);
    }

    pcap_loop(handle, -1, got_packet, NULL);

    pcap_close(handle);
    return 0;
}