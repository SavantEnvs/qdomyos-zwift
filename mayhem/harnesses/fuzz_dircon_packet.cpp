// Wahoo DIRCON TCP framing parser (src/devices/dircon/dirconpacket.cpp).
// dirconprocessor (server, LAN peers) and wahoodirconbike/treadmill (client) feed the
// received socket buffer to DirconPacket::parse() in a loop, consuming the returned length
// and re-encoding responses. We mirror that loop on the fuzzer bytes.
#include <QByteArray>
#include <QString>
#include <cstdint>
#include "dirconpacket.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    int last_seq = data[0];
    QByteArray buf(reinterpret_cast<const char *>(data + 1), int(size - 1));
    // Same loop as dirconprocessor::tcpDataAvailable (src/devices/dircon/dirconprocessor.cpp).
    while (true) {
        DirconPacket pkt;
        int buflimit = pkt.parse(buf, last_seq), rembuf;
        QString s = QString(pkt);
        (void)s;
        if (buflimit > 0) {
            rembuf = buflimit;
            if (pkt.isRequest)
                last_seq = pkt.SequenceNumber;
            else if (pkt.Identifier != DPKT_MSGID_UNSOLICITED_CHARACTERISTIC_NOTIFICATION)
                last_seq += 1;
        } else if (buflimit < DPKT_PARSE_ERROR) {
            rembuf = -buflimit - DPKT_PARSE_ERROR;
        } else
            rembuf = -1;
        if (rembuf >= 0)
            buf = buf.mid(rembuf);
        if (buflimit > 0) {
            QByteArray out = pkt.encode(pkt.SequenceNumber);
            (void)out;
        }
        if (rembuf <= 0 || buf.isEmpty())
            break;
    }
    return 0;
}
