package com.example.adblock.net

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** 传输层协议号(IPv4 header 的 protocol 字段) */
const val PROTOCOL_TCP = 6
const val PROTOCOL_UDP = 17

/** TCP 标志位 */
const val TCP_FIN = 0x01
const val TCP_SYN = 0x02
const val TCP_RST = 0x04
const val TCP_PSH = 0x08
const val TCP_ACK = 0x10

/** 解析后的 IPv4 头 */
data class Ip4Header(
    val headerLength: Int,
    val totalLength: Int,
    val protocol: Int,
    val sourceAddress: Int,
    val destinationAddress: Int,
)

/** 解析后的 TCP 头 */
data class TcpHeader(
    val sourcePort: Int,
    val destinationPort: Int,
    val sequenceNumber: Long,
    val acknowledgementNumber: Long,
    val flags: Int,
    val headerLength: Int,
)

/** 解析后的 UDP 头 */
data class UdpHeader(
    val sourcePort: Int,
    val destinationPort: Int,
)

/**
 * 报文解析 / 校验和 / 构造工具。
 * 所有数值均按网络字节序(大端)处理。
 */
object PacketUtils {

    /** 解析 IPv4 头(调用前需确认 packet[0] 高 4 位 == 4) */
    fun parseIp4Header(packet: ByteArray): Ip4Header {
        val headerLength = (packet[0].toInt() and 0x0F) * 4
        val totalLength = ((packet[2].toInt() and 0xFF) shl 8) or (packet[3].toInt() and 0xFF)
        val protocol = packet[9].toInt() and 0xFF
        val sourceAddress = ByteBuffer.wrap(packet, 12, 4).order(ByteOrder.BIG_ENDIAN).int
        val destinationAddress = ByteBuffer.wrap(packet, 16, 4).order(ByteOrder.BIG_ENDIAN).int
        return Ip4Header(headerLength, totalLength, protocol, sourceAddress, destinationAddress)
    }

    fun parseTcpHeader(packet: ByteArray, offset: Int): TcpHeader {
        val bb = ByteBuffer.wrap(packet, offset, 20).order(ByteOrder.BIG_ENDIAN)
        val sourcePort = bb.short.toInt() and 0xFFFF
        val destinationPort = bb.short.toInt() and 0xFFFF
        val sequenceNumber = bb.int.toLong() and 0xFFFFFFFFL
        val acknowledgementNumber = bb.int.toLong() and 0xFFFFFFFFL
        val dataOffset = ((bb.get().toInt() and 0xFF) ushr 4) * 4
        val flags = bb.get().toInt() and 0xFF
        return TcpHeader(sourcePort, destinationPort, sequenceNumber, acknowledgementNumber, flags, dataOffset)
    }

    fun parseUdpHeader(packet: ByteArray, offset: Int): UdpHeader {
        val bb = ByteBuffer.wrap(packet, offset, 8).order(ByteOrder.BIG_ENDIAN)
        val sourcePort = bb.short.toInt() and 0xFFFF
        val destinationPort = bb.short.toInt() and 0xFFFF
        return UdpHeader(sourcePort, destinationPort)
    }

    /** 32 位 IPv4 地址转点分十进制字符串 */
    fun intToAddress(ip: Int): String = "%d.%d.%d.%d".format(
        (ip ushr 24) and 0xFF, (ip ushr 16) and 0xFF, (ip ushr 8) and 0xFF, ip and 0xFF,
    )

    // ---------------- 校验和 ----------------

    /** 对单个字节数组做 16 位一的补码求和(不折叠、不取反) */
    private fun checksumSum(data: ByteArray): Int {
        var sum = 0
        var i = 0
        while (i + 1 < data.size) {
            sum += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < data.size) {
            sum += (data[i].toInt() and 0xFF) shl 8
        }
        return sum
    }

    private fun foldAndComplement(sum: Int): Int {
        var s = sum
        while ((s ushr 16) != 0) {
            s = (s and 0xFFFF) + (s ushr 16)
        }
        return s.inv() and 0xFFFF
    }

    /** IPv4 头校验和(覆盖 headerLength 字节,校验和字段需为 0) */
    fun ipHeaderChecksum(packet: ByteArray, headerLength: Int): Int {
        val copy = packet.copyOf(headerLength)
        copy[10] = 0
        copy[11] = 0
        return foldAndComplement(checksumSum(copy))
    }

    /** TCP 校验和(伪首部 + TCP 段) */
    fun tcpChecksum(sourceAddress: Int, destinationAddress: Int, segment: ByteArray): Int {
        val pseudo = ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN)
            .putInt(sourceAddress)
            .putInt(destinationAddress)
            .put(0x00.toByte())
            .put(PROTOCOL_TCP.toByte())
            .putShort(segment.size.toShort())
            .array()
        return foldAndComplement(checksumSum(pseudo + segment))
    }

    /** UDP 校验和(IPv4 下允许为 0;这里始终计算) */
    fun udpChecksum(sourceAddress: Int, destinationAddress: Int, segment: ByteArray): Int {
        val pseudo = ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN)
            .putInt(sourceAddress)
            .putInt(destinationAddress)
            .put(0x00.toByte())
            .put(PROTOCOL_UDP.toByte())
            .putShort(segment.size.toShort())
            .array()
        return foldAndComplement(checksumSum(pseudo + segment))
    }

    // ---------------- 报文构造 ----------------

    /**
     * 构造一个完整的 IPv4+TCP 报文(用于向 VPN 客户端回复)。
     */
    fun buildTcpPacket(
        sourceAddress: Int,
        destinationAddress: Int,
        sourcePort: Int,
        destinationPort: Int,
        sequenceNumber: Long,
        acknowledgementNumber: Long,
        flags: Int,
        payload: ByteArray? = null,
    ): ByteArray {
        val payloadLength = payload?.size ?: 0
        val tcpLength = 20 + payloadLength
        val totalLength = 20 + tcpLength
        val packet = ByteArray(totalLength)
        val bb = ByteBuffer.wrap(packet).order(ByteOrder.BIG_ENDIAN)

        // IPv4 头
        packet[0] = 0x45.toByte() // version 4, IHL 5
        packet[1] = 0
        packet[2] = (totalLength ushr 8).toByte()
        packet[3] = totalLength.toByte()
        packet[4] = 0; packet[5] = 0
        packet[6] = 0x40.toByte() // DF
        packet[7] = 0
        packet[8] = 64 // TTL
        packet[9] = PROTOCOL_TCP.toByte()
        bb.putInt(12, sourceAddress)
        bb.putInt(16, destinationAddress)

        // TCP 头
        val tcpOffset = 20
        bb.putShort(tcpOffset, sourcePort.toShort())
        bb.putShort(tcpOffset + 2, destinationPort.toShort())
        bb.putInt(tcpOffset + 4, sequenceNumber.toInt())
        bb.putInt(tcpOffset + 8, acknowledgementNumber.toInt())
        packet[tcpOffset + 12] = 0x50 // data offset 5
        packet[tcpOffset + 13] = flags.toByte()
        bb.putShort(tcpOffset + 14, 0xFFFF.toShort()) // window
        packet[tcpOffset + 18] = 0; packet[tcpOffset + 19] = 0

        payload?.let { System.arraycopy(it, 0, packet, tcpOffset + 20, payloadLength) }

        // 校验和
        val tcpSegment = packet.copyOfRange(tcpOffset, totalLength)
        bb.putShort(tcpOffset + 16, tcpChecksum(sourceAddress, destinationAddress, tcpSegment).toShort())
        bb.putShort(10, ipHeaderChecksum(packet, 20).toShort())
        return packet
    }

    /**
     * 构造一个完整的 IPv4+UDP 报文。
     */
    fun buildUdpPacket(
        sourceAddress: Int,
        destinationAddress: Int,
        sourcePort: Int,
        destinationPort: Int,
        payload: ByteArray? = null,
    ): ByteArray {
        val payloadLength = payload?.size ?: 0
        val udpLength = 8 + payloadLength
        val totalLength = 20 + udpLength
        val packet = ByteArray(totalLength)
        val bb = ByteBuffer.wrap(packet).order(ByteOrder.BIG_ENDIAN)

        packet[0] = 0x45.toByte()
        packet[1] = 0
        packet[2] = (totalLength ushr 8).toByte()
        packet[3] = totalLength.toByte()
        packet[4] = 0; packet[5] = 0
        packet[6] = 0x40.toByte()
        packet[7] = 0
        packet[8] = 64
        packet[9] = PROTOCOL_UDP.toByte()
        bb.putInt(12, sourceAddress)
        bb.putInt(16, destinationAddress)

        val udpOffset = 20
        bb.putShort(udpOffset, sourcePort.toShort())
        bb.putShort(udpOffset + 2, destinationPort.toShort())
        bb.putShort(udpOffset + 4, udpLength.toShort())
        bb.putShort(udpOffset + 6, 0)

        payload?.let { System.arraycopy(it, 0, packet, udpOffset + 8, payloadLength) }

        val udpSegment = packet.copyOfRange(udpOffset, totalLength)
        bb.putShort(udpOffset + 6, udpChecksum(sourceAddress, destinationAddress, udpSegment).toShort())
        bb.putShort(10, ipHeaderChecksum(packet, 20).toShort())
        return packet
    }
}
