/*
 * This file is part of PCAPdroid.
 *
 * PCAPdroid is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * PCAPdroid is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with PCAPdroid.  If not, see <http://www.gnu.org/licenses/>.
 *
 * Copyright 2022 - Emanuele Faranda
 */

#include "test_utils.h"

#define TEST_SNAPLEN 256
#define TEST_MAX_PKTS 8
#define TEST_MAX_SIZE 10240

static int stop_callback_count;
static pcap_dump_stop_reason_t last_stop_reason;
static int direct_dump_callback_count;
static uint64_t direct_dump_bytes;

static void record_dump_stop(struct pcapdroid *pd,
                             pcap_dump_stop_reason_t reason) {
  (void)pd;
  stop_callback_count++;
  last_stop_reason = reason;
}

static void record_direct_dump(struct pcapdroid *pd, const int8_t *buf,
                               int dump_size) {
  assert(pd != NULL);
  assert(buf != NULL);
  assert(dump_size > 0);
  direct_dump_callback_count++;
  direct_dump_bytes += dump_size;
}

static int get_pcapng_preamble_size() {
  pcapdroid_t pd = {0};
  pcap_dumper_t *dumper = pcap_new_dumper(PCAPNG_DUMP, false, 65535, 0,
                                          NULL, &pd);
  char *preamble = NULL;

  assert(dumper != NULL);
  int preamble_size = pcap_get_preamble(dumper, &preamble);
  assert(preamble_size > 0);
  assert(preamble != NULL);
  assert(pcap_get_dump_size(dumper) == (uint64_t)preamble_size);

  pd_free(preamble);
  pcap_destroy_dumper(dumper);
  return preamble_size;
}

/* ******************************************************* */

/* Tests that packets are correctly truncated to honor the "snaplen"
 * dump parameter. */
static void test_snaplen() {
  pcap_hdr_t hdr;
  pcap_rec_t rec;
  pcapdroid_t *pd = pd_init_test(PCAP_PATH "/metadata.pcap");
  bool at_least_one_pkt_truncated = false;

  // Run
  pd->pcap_dump.snaplen = TEST_SNAPLEN;
  pd_dump_to_file(pd);
  pd_run(pd);
  pd_done_dump();

  // Verify
  assert_pcap_header(&hdr);
  assert(hdr.snaplen == TEST_SNAPLEN);

  // The size of all the packets must be <= of the snaplen
  while(next_pcap_record(&rec)) {
    assert(rec.incl_len <= TEST_SNAPLEN);
    at_least_one_pkt_truncated |= (rec.incl_len != rec.orig_len);
  }

  // For this test to be effective, at least one packet must be trucated
  // due to the snaplen
  assert(at_least_one_pkt_truncated);

  pd_free_test(pd);
}

/* ******************************************************* */

/* Tests that at most "max_pkts_per_flow" packets are dumped for each
 * flow. */
static void max_pkts_per_flow() {
  pcap_hdr_t hdr;
  pcap_rec_t rec;
  u_char *buf;
  int num_pkts = 0;
  pcapdroid_t *pd = pd_init_test(PCAP_PATH "/two_flows.pcap");
  zdtun_ip_t local_ip, ip1, ip2;

  assert(zdtun_parse_ip("192.168.1.10", &local_ip) == 4);
  assert(zdtun_parse_ip("216.58.208.164", &ip1) == 4);
  assert(zdtun_parse_ip("142.250.180.131", &ip2) == 4);

  // Run
  pd->pcap_dump.max_pkts_per_flow = TEST_MAX_PKTS;
  pd_dump_to_file(pd);
  pd_run(pd);
  pd_done_dump();

  // Verify
  assert_pcap_header(&hdr);

  while((buf = next_pcap_record(&rec))) {
    zdtun_pkt_t pkt;
    zdtun_ip_t *expected_ip;
    zdtun_ip_t *remote_ip;
    zdtun_ip_t src_ip, dst_ip;

    assert0(zdtun_parse_pkt(pd->zdt, (char*)buf, rec.incl_len, &pkt));
    src_ip = pkt.tuple.src_ip;
    dst_ip = pkt.tuple.dst_ip;

    remote_ip = (zdtun_cmp_ip(4, &src_ip, &local_ip) == 0) ?
        &dst_ip : &src_ip;

#if 0
    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, remote_ip, ip, sizeof(ip));
    log_i("IP: %s", ip);
#endif

    // The pcap files contains two consecutive flows. PCAPdroid must
    // only dump the first TEST_MAX_PKTS of each flow.
    expected_ip = (num_pkts < TEST_MAX_PKTS) ? &ip1 : &ip2;
    assert_ip_equal(4, remote_ip, expected_ip);

    num_pkts++;
  }

  assert(num_pkts == 2 * TEST_MAX_PKTS);

  pd_free_test(pd);
}

/* ******************************************************* */

/* Tests that at most "max_dump_size" bytes are dumped. */
static void max_dump_size() {
  pcap_hdr_t hdr;
  pcap_rec_t rec;
  pcapdroid_t *pd = pd_init_test(PCAP_PATH "/metadata.pcap");
  u_int dump_size;

  // Run
  pd->pcap_dump.max_dump_size = TEST_MAX_SIZE;
  pd_dump_to_file(pd);
  pd_run(pd);
  pd_done_dump();

  // Verify
  assert_pcap_header(&hdr);
  dump_size = sizeof(hdr);

  while(next_pcap_record(&rec))
    dump_size += sizeof(rec) + rec.incl_len;

  assert(dump_size <= TEST_MAX_SIZE);

  pd_free_test(pd);
}

/* PCAPNG must flush the last valid block and stop cleanly at the limit. */
static void max_dump_size_pcapng() {
  pcapdroid_t *pd = pd_init_test(PCAP_PATH "/metadata.pcap");

  stop_callback_count = 0;
  last_stop_reason = PCAP_DUMP_STOP_NORMAL;
  pd->cb.stop_pcap_dump = record_dump_stop;
  pd->pcap_dump.pcapng_format = true;
  pd->pcap_dump.max_dump_size = TEST_MAX_SIZE;
  pd_dump_to_file(pd);
  pd_run(pd);
  pd_done_dump();

  assert(pd_dump_file_size() > 0);
  assert(pd_dump_file_size() <= TEST_MAX_SIZE);
  assert(stop_callback_count == 1);
  assert(last_stop_reason == PCAP_DUMP_STOP_MAX_SIZE);
  pd_free_test(pd);
}

/* An item which ends exactly at max_dump_size is valid; only the next item
 * stops the dump, while the valid buffered tail is still exported once. */
static void max_dump_size_pcapng_exact() {
  pcapdroid_t pd = {0};
  struct timeval tv = {.tv_sec = 1, .tv_usec = 2};
  const char packet[] = {0x45};
  const uint64_t packet_block_size = sizeof(pcapng_enh_packet_block_t)
      + 4 /* trailing total_length */
      + 4 /* one-byte packet plus padding */;
  const uint64_t max_dump_size = get_pcapng_preamble_size()
      + packet_block_size;

  direct_dump_callback_count = 0;
  direct_dump_bytes = 0;
  pcap_dumper_t *dumper = pcap_new_dumper(PCAPNG_DUMP, false, 65535,
                                          max_dump_size,
                                          record_direct_dump, &pd);
  assert(dumper != NULL);
  assert(!pcap_max_dump_size_reached(dumper));

  assert(pcap_dump_packet(dumper, packet, sizeof(packet), &tv, -1, 0));
  assert(pcap_get_dump_size(dumper) == max_dump_size);
  assert(!pcap_max_dump_size_reached(dumper));

  assert(!pcap_dump_packet(dumper, packet, sizeof(packet), &tv, -1, 0));
  assert(pcap_get_dump_size(dumper) == max_dump_size);
  assert(pcap_max_dump_size_reached(dumper));
  assert(direct_dump_callback_count == 0);
  assert(direct_dump_bytes == 0);

  pcap_destroy_dumper(dumper);
  assert(direct_dump_callback_count == 1);
  assert(direct_dump_bytes == packet_block_size);
}

/* With room for the preamble only, the first packet stops the dump exactly
 * once and the rest of the capture cannot append packet data. */
static void max_dump_size_pcapng_preamble() {
  pcapdroid_t *pd = pd_init_test(PCAP_PATH "/metadata.pcap");

  stop_callback_count = 0;
  last_stop_reason = PCAP_DUMP_STOP_NORMAL;
  direct_dump_callback_count = 0;
  direct_dump_bytes = 0;
  pd->cb.stop_pcap_dump = record_dump_stop;
  pd->cb.send_pcap_dump = record_direct_dump;
  pd->pcap_dump.enabled = true;
  pd->pcap_dump.pcapng_format = true;
  pd->pcap_dump.max_dump_size = get_pcapng_preamble_size();

  pd_run(pd);

  assert(pd->pcap_dump.dumper == NULL);
  assert(stop_callback_count == 1);
  assert(last_stop_reason == PCAP_DUMP_STOP_MAX_SIZE);
  assert(direct_dump_callback_count == 0);
  assert(direct_dump_bytes == 0);
  pd_free_test(pd);
}

/* A limit smaller than the preamble stops before packet processing and must
 * not trigger a second stop at capture teardown. */
static void max_dump_size_pcapng_tiny() {
  pcapdroid_t *pd = pd_init_test(PCAP_PATH "/metadata.pcap");
  const int preamble_size = get_pcapng_preamble_size();

  assert(preamble_size > 1);
  stop_callback_count = 0;
  last_stop_reason = PCAP_DUMP_STOP_NORMAL;
  direct_dump_callback_count = 0;
  direct_dump_bytes = 0;
  pd->cb.stop_pcap_dump = record_dump_stop;
  pd->cb.send_pcap_dump = record_direct_dump;
  pd->pcap_dump.enabled = true;
  pd->pcap_dump.pcapng_format = true;
  pd->pcap_dump.max_dump_size = preamble_size - 1;

  pd_run(pd);

  assert(pd->pcap_dump.dumper == NULL);
  assert(stop_callback_count == 1);
  assert(last_stop_reason == PCAP_DUMP_STOP_MAX_SIZE);
  assert(direct_dump_callback_count == 0);
  assert(direct_dump_bytes == 0);
  pd_free_test(pd);
}

/* ******************************************************* */

int main(int argc, char **argv) {
  add_test("snaplen", test_snaplen);
  add_test("max_pkts_per_flow", max_pkts_per_flow);
  add_test("max_dump_size", max_dump_size);
  add_test("max_dump_size_pcapng", max_dump_size_pcapng);
  add_test("max_dump_size_pcapng_exact", max_dump_size_pcapng_exact);
  add_test("max_dump_size_pcapng_preamble", max_dump_size_pcapng_preamble);
  add_test("max_dump_size_pcapng_tiny", max_dump_size_pcapng_tiny);

  run_test(argc, argv);
  return 0;
}
