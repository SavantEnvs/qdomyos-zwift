// Known-answer test for DirconPacket (src/devices/dircon/dirconpacket.cpp): a DISCOVER_SERVICES
// response carrying two 128-bit service UUIDs must parse to those UUIDs, and encoding a
// DISCOVER_CHARACTERISTICS reply must reproduce the Wahoo wire format byte for byte.
#include <QByteArray>
#include <cstdio>
#include "dirconpacket.h"

static int failures = 0, passes = 0;
#define CHECK(name, cond) do { if (cond) { passes++; printf("PASS %s\n", name); } \
    else { failures++; printf("FAIL %s\n", name); } } while (0)

int main() {
    const QByteArray base = QByteArray::fromHex("0000000000001000800000805f9b34fb");
    QByteArray svc1 = base, svc2 = base;
    svc1[2] = 0x18; svc1[3] = 0x26;
    svc2[2] = 0x18; svc2[3] = 0x0d;
    QByteArray frame = QByteArray::fromHex("01010700") + QByteArray::fromHex("0020") + svc1 + svc2;
    DirconPacket p;
    int rv = p.parse(frame, 7);
    CHECK("discover_services_len", rv == 6 + 32);
    CHECK("discover_services_uuids", p.uuids.size() == 2 && p.uuids.value(0) == 0x1826 && p.uuids.value(1) == 0x180d);
    CHECK("discover_services_id", p.Identifier == DPKT_MSGID_DISCOVER_SERVICES && p.SequenceNumber == 7);

    DirconPacket wait;
    CHECK("short_frame_waits", wait.parse(frame.left(20), 7) == DPKT_PARSE_WAIT);

    DirconPacket c;
    c.Identifier = DPKT_MSGID_DISCOVER_CHARACTERISTICS;
    c.isRequest = false;
    c.uuid = 0x1826;
    c.uuids.append(0x2ad2);
    c.additional_data.append(char(DPKT_CHAR_PROP_FLAG_NOTIFY));
    QByteArray enc = c.encode(9);
    QByteArray exp = QByteArray::fromHex("01020900") + QByteArray::fromHex("0021") + svc1;
    QByteArray ch = base; ch[2] = 0x2a; ch[3] = char(0xd2);
    exp += ch; exp.append(char(DPKT_CHAR_PROP_FLAG_NOTIFY));
    CHECK("encode_discover_chars", enc == exp);
    DirconPacket back;
    CHECK("roundtrip_chars", back.parse(enc, 9) == enc.size() && back.uuid == 0x1826 &&
                              back.uuids.size() == 1 && back.uuids.value(0) == 0x2ad2 &&
                              back.additional_data == QByteArray(1, char(DPKT_CHAR_PROP_FLAG_NOTIFY)));
    printf("dircon known-answer: %d passed, %d failed\n", passes, failures);
    return failures ? 1 : 0;
}
