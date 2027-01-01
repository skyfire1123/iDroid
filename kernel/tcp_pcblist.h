// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <cstring>

namespace idroid::tcp_pcblist {
// Darwin LP64 wire layout: XNU bsd/netinet/{in_pcb,tcp_var}.h,
// bsd/sys/socketvar.h and the record order in bsd/netinet/in_pcblist.c.
// The lengths use 4-byte packing, the following object starts at an 8-byte
// boundary. Unsupported counters, pointers and flags remain zero.
struct Generation {
  uint32_t length = 24, count;
  uint64_t generation = 1, sockets = 1;
};
static_assert(sizeof(Generation) == 24);

struct Record {
  static constexpr unsigned socket = 104, receive = socket + 104, send = receive + 32,
                            stats = send + 32, tcp = stats + 136;
  uint8_t bytes[tcp + 208]{};

  template<class T> void put(unsigned offset, T v) {
    std::memcpy(bytes + offset, &v, sizeof v);
  }
  void block(unsigned offset, uint32_t length, uint32_t kind) {
    put(offset, length);
    put(offset + 4, kind);
  }
  // Addresses and ports are already in network order (IPv4 in the last 4 bytes).
  template<class Tuple>
  Record(const Tuple& t, bool v6, int32_t pid, uint32_t uid, uint64_t handle) {
    block(0, 104, 16);
    put(8, handle);
    put(16, t.remote_port);
    put(18, t.local_port);
    put(28, uint64_t{1});
    bytes[44] = v6 ? 2 : 1;
    bytes[46] = 6;
    std::memcpy(bytes + 48, &t.remote, 16);
    std::memcpy(bytes + 64, &t.local, 16);

    block(socket, 104, 1);
    put(socket + 8, handle);
    put(socket + 16, uint16_t{1});
    if (t.state == 4) put(socket + 26, uint16_t{2});
    put(socket + 28, handle);
    put(socket + 36, uint32_t{6});
    put(socket + 40, uint32_t(v6 ? 30 : 2));
    put(socket + 64, uid);
    put(socket + 68, pid);
    put(socket + 72, pid);
    put(socket + 76, uint64_t{1});
    block(receive, 32, 2);
    block(send, 32, 4);
    block(stats, 136, 8);
    block(tcp, 204, 32);
    put(tcp + 36, uint32_t(t.state));
  }
};
static_assert(sizeof(Record) == 616);
}  // namespace idroid::tcp_pcblist
