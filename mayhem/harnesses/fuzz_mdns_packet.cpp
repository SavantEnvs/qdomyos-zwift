// mDNS/DNS packet parser from the bundled qmdnsengine (src/qmdnsengine/src/src/dns.cpp).
// QMdnsEngine::Server::onReadyRead() hands every multicast UDP datagram received on port
// 5353 to fromPacket(); the parsed Message is then re-serialized for responses (toPacket).
#include <QByteArray>
#include <cstdint>
#include <qmdnsengine/dns.h>
#include <qmdnsengine/message.h>
#include <qmdnsengine/query.h>
#include <qmdnsengine/record.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    QByteArray packet(reinterpret_cast<const char *>(data), int(size));
    QMdnsEngine::Message message;
    if (QMdnsEngine::fromPacket(packet, message)) {
        QByteArray out;
        QMdnsEngine::toPacket(message, out);
        QMdnsEngine::Message again;
        QMdnsEngine::fromPacket(out, again);
    }
    return 0;
}
