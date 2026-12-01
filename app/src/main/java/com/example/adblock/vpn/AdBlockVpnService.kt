package com.example.adblock.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.util.Log
import com.example.adblock.net.PROTOCOL_TCP
import com.example.adblock.net.PROTOCOL_UDP
import com.example.adblock.net.PacketUtils
import com.example.adblock.net.Blocklist
import com.example.adblock.net.DnsUtils
import com.example.adblock.net.TlsUtils
import com.example.adblock.net.TCP_ACK
import com.example.adblock.net.TCP_FIN
import com.example.adblock.net.TCP_PSH
import com.example.adblock.net.TCP_RST
import com.example.adblock.net.TCP_SYN
import com.example.adblock.net.Ip4Header
import com.example.adblock.net.TcpHeader
import com.example.adblock.net.UdpHeader
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.channels.SocketChannel
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import kotlin.concurrent.thread
import kotlin.random.Random

/**
 * 广告屏蔽 VPN 服务(P1:透明转发)。
 *
 * 用 VpnService 建立本地 VPN(TUN),把所有 IPv4 流量引进来,
 * 再通过普通 socket 转发到真实目的地 —— 相当于一个本地透明代理。
 * 后续阶段在此之上叠加 DNS 过滤 / SNI 拦截 / HTTPS 过滤。
 */
class AdBlockVpnService : VpnService() {

    companion object {
        private const val TAG = "AdBlockVpn"
        private const val VPN_ADDRESS = "10.0.0.2"
        private const val VPN_ROUTE = "0.0.0.0"
        private const val VPN_MTU = 1280
        private const val UDP_TIMEOUT_MS = 60_000L
        private const val DEBUG = false
        private const val CHANNEL_ID = "adblock_vpn"
        private const val NOTIFICATION_ID = 1

        // 拦截统计(与 UI 共享)
        @Volatile var dnsBlocked = 0
        @Volatile var sniBlocked = 0
        @Volatile var dotBlocked = 0
        @Volatile var blocklistSize = 0

        // 服务实例,供 UI 主动断开 VPN
        @Volatile var instance: AdBlockVpnService? = null
    }

    @Volatile private var running = false
    private var vpnInterface: ParcelFileDescriptor? = null

    private val tcpConnections = ConcurrentHashMap<String, TcpConnection>()
    private val udpConnections = ConcurrentHashMap<String, UdpConnection>()
    private val blocklist = Blocklist()

    /** 已知 DoH 服务器域名(拦截后让 App 回落到明文 DNS,从而被我们过滤) */
    private val dohServers = setOf(
        "dns.google",
        "cloudflare-dns.com",
        "dns.quad9.net",
        "doh.pub",
        "dns.alidns.com",
        "dns.nextdns.io",
    )

    private fun isDohServer(host: String): Boolean {
        var d = host.lowercase()
        while (true) {
            if (d in dohServers) return true
            val dot = d.indexOf('.')
            if (dot < 0) return false
            d = d.substring(dot + 1)
        }
    }

    private val writeLock = Object()
    private var tunOutput: FileOutputStream? = null

    override fun onCreate() {
        super.onCreate()
        instance = this
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (!running) {
            dnsBlocked = 0
            sniBlocked = 0
            dotBlocked = 0
            if (!establishVpn()) {
                Log.e(TAG, "无法建立 VPN(可能未授权)")
                stopSelf()
                return START_NOT_STICKY
            }
            running = true
            startForegroundNotification()
            thread(name = "blocklist-loader") { loadBlocklist() }
            thread(name = "vpn-read-loop") { readLoop() }
        }
        return START_STICKY
    }

    private fun startForegroundNotification() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID, "广告屏蔽", NotificationManager.IMPORTANCE_LOW
            ).apply { description = "广告屏蔽 VPN 运行状态" }
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
        val notification = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("广告屏蔽已开启")
            .setContentText("正在拦截广告与追踪")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .build()
        startForeground(NOTIFICATION_ID, notification)
    }

    private fun loadBlocklist() {
        try {
            assets.open("blocklist.txt").use { blocklist.loadFromStream(it) }
            blocklistSize = blocklist.size
            flog("黑名单加载完成: ${blocklist.size} 条")
        } catch (e: Exception) {
            flog("黑名单加载失败: ${e.message}")
        }
    }

    override fun onDestroy() {
        running = false
        closeAllConnections()
        vpnInterface?.close()
        vpnInterface = null
        instance = null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        }
        super.onDestroy()
    }

    /** 主动断开 VPN(供关闭按钮调用) */
    fun disconnect() {
        running = false
        closeAllConnections()
        vpnInterface?.close()
        vpnInterface = null
        stopSelf()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    // ---------------- VPN 建立 ----------------

    private fun establishVpn(): Boolean {
        val builder = Builder()
            .setSession("AdBlock")
            .addAddress(VPN_ADDRESS, 32)
            .addRoute(VPN_ROUTE, 0)
            .addDnsServer("223.5.5.5")       // 阿里 AliDNS
            .addDnsServer("114.114.114.114") // 114DNS(国内,速度快)
            .addDisallowedApplication(packageName) // 排除本应用自身,避免转发 socket 回环
            .setMtu(VPN_MTU)
            .setBlocking(true)

        val pfd = builder.establish() ?: return false
        vpnInterface = pfd
        tunOutput = FileOutputStream(pfd.fileDescriptor)
        return true
    }

    // ---------------- 主循环:TUN 读取与分发 ----------------

    private var packetCount = 0

    private fun readLoop() {
        val input = vpnInterface?.let { FileInputStream(it.fileDescriptor) } ?: return
        // TUN 是面向报文的(一次 read 返回一个完整包),必须整包读取,不能先读 20 字节再读剩余
        val buffer = ByteArray(65535)
        while (running) {
            val length = try {
                input.read(buffer)
            } catch (e: Exception) {
                Log.e(TAG, "读 TUN 异常: ${e.message}", e)
                break
            }
            if (length <= 0) break
            val packet = buffer.copyOf(length)
            if ((packet[0].toInt() and 0xF0) ushr 4 != 4) continue // 跳过非 IPv4(暂不支持 IPv6)
            val ipHeader = PacketUtils.parseIp4Header(packet)
            if (packetCount < 30) {
                flog("包#$packetCount proto=${ipHeader.protocol} ${PacketUtils.intToAddress(ipHeader.sourceAddress)} -> ${PacketUtils.intToAddress(ipHeader.destinationAddress)}")
                packetCount++
            }
            when (ipHeader.protocol) {
                PROTOCOL_TCP -> handleTcp(packet, ipHeader)
                PROTOCOL_UDP -> handleUdp(packet, ipHeader)
                // ICMP 等其他协议:P1 暂不处理,直接丢弃
            }
            cleanupExpiredUdp()
        }
    }

    // ---------------- TCP ----------------

    private fun handleTcp(packet: ByteArray, ipHeader: Ip4Header) {
        val tcpHeader = PacketUtils.parseTcpHeader(packet, ipHeader.headerLength)
        if (tcpHeader.flags and TCP_SYN != 0 && tcpHeader.flags and TCP_ACK == 0) {
            Log.d(TAG, "TCP SYN -> ${PacketUtils.intToAddress(ipHeader.destinationAddress)}:${tcpHeader.destinationPort}")
        }
        val key = tcpKey(ipHeader, tcpHeader)
        val conn = tcpConnections.getOrPut(key) {
            TcpConnection(ipHeader.sourceAddress, tcpHeader.sourcePort, ipHeader.destinationAddress, tcpHeader.destinationPort)
        }
        conn.onPacket(packet, ipHeader, tcpHeader)
    }

    private fun tcpKey(ip: Ip4Header, tcp: TcpHeader): String =
        "tcp:${ip.sourceAddress}:${tcp.sourcePort}->${ip.destinationAddress}:${tcp.destinationPort}"

    /**
     * 一条 TCP 连接:在 VPN 侧终结客户端 TCP,再向真实服务器新建一条 TCP,双向泵数据。
     */
    private inner class TcpConnection(
        private val clientAddress: Int,
        private val clientPort: Int,
        private val destinationAddress: Int,
        private val destinationPort: Int,
    ) {
        private var channel: SocketChannel? = null
        private var mySeqToSend: Long = 0
        private var clientAck: Long = 0
        private var sniChecked = false
        @Volatile private var established = false
        @Volatile private var closed = false

        fun onPacket(packet: ByteArray, ipHeader: Ip4Header, tcpHeader: TcpHeader) {
            val payload = extractTcpPayload(packet, ipHeader.headerLength, tcpHeader.headerLength)
            val flags = tcpHeader.flags

            if (flags and TCP_SYN != 0 && flags and TCP_ACK == 0) {
                handleSyn(tcpHeader.sequenceNumber)
                return
            }
            if (flags and TCP_RST != 0) {
                close()
                return
            }
            if (established) {
                handleData(tcpHeader.sequenceNumber, flags, payload)
            }
        }

        private fun handleSyn(clientSeq: Long) {
            clientAck = clientSeq + 1 // 提前设置,供 SYN-ACK 与失败 RST 使用
            val dst = PacketUtils.intToAddress(destinationAddress)
            // DoT 阻断(853 端口)
            if (destinationPort == 853) {
                dotBlocked++
                flog("DoT 阻断 $dst:853")
                sendPacketLocked(TCP_RST or TCP_ACK, null)
                close()
                return
            }
            thread(name = "tcp-connect") {
                try {
                    flog("TCP connect 开始 $dst:$destinationPort")
                    val ch = SocketChannel.open()
                    ch.configureBlocking(false)
                    val prot = protect(ch.socket())
                    flog("TCP protect 结果=$prot $dst:$destinationPort")
                    ch.connect(InetSocketAddress(dst, destinationPort))
                    var connected = false
                    val deadline = System.currentTimeMillis() + 5000
                    while (!connected && System.currentTimeMillis() < deadline) {
                        connected = ch.finishConnect()
                        if (!connected) Thread.sleep(50)
                    }
                    if (!connected) throw java.net.SocketTimeoutException("connect timeout")
                    ch.configureBlocking(true)
                    ch.socket().tcpNoDelay = true
                    flog("TCP 已连接 $dst:$destinationPort")
                    synchronized(this@TcpConnection) {
                        channel = ch
                        mySeqToSend = Random.nextLong() and 0xFFFFFFFFL
                        established = true
                        sendPacketLocked(TCP_SYN or TCP_ACK, null)
                        flog("已发 SYN-ACK seq=$mySeqToSend ack=$clientAck")
                    }
                    readLoop(ch)
                } catch (t: Throwable) {
                    flog("TCP 连接失败 $dst:$destinationPort: ${t.javaClass.name} ${t.message}")
                    synchronized(this@TcpConnection) {
                        if (!established) {
                            try { sendPacketLocked(TCP_RST or TCP_ACK, null) } catch (_: Throwable) {}
                        }
                    }
                    close()
                }
            }
        }

        private fun handleData(seq: Long, flags: Int, payload: ByteArray) {
            synchronized(this@TcpConnection) {
                if (!established) return
                val fin = flags and TCP_FIN != 0
                // SNI 拦截(仅 HTTPS 443 的第一个数据包)
                if (!sniChecked && destinationPort == 443 && payload.isNotEmpty()) {
                    sniChecked = true
                    val sni = TlsUtils.extractSni(payload)
                    if (sni != null && (blocklist.isBlocked(sni) || isDohServer(sni))) {
                        sniBlocked++
                        flog("SNI 拦截: $sni")
                        sendPacketLocked(TCP_RST or TCP_ACK, null)
                        close()
                        return
                    }
                }
                // 先立即 ACK,再转发数据;ACK 号只增不减(避免重传导致回退)
                if (payload.isNotEmpty() || fin) {
                    val newAck = seq + payload.size + (if (fin) 1 else 0)
                    if (newAck > clientAck) clientAck = newAck
                    sendPacketLocked(TCP_ACK, null)
                    if (payload.isNotEmpty()) flog("C→S seq=$seq size=${payload.size} ack=$clientAck")
                }
                if (payload.isNotEmpty()) {
                    try {
                        val buf = java.nio.ByteBuffer.wrap(payload)
                        while (buf.hasRemaining()) {
                            channel?.write(buf)
                        }
                    } catch (e: Exception) {
                        flog("C→S 写失败: ${e.message}")
                        close()
                        return
                    }
                }
                if (fin) {
                    try { channel?.shutdownOutput() } catch (_: Exception) {}
                }
            }
        }

        private fun readLoop(ch: SocketChannel) {
            // 缓冲区必须 ≤ TUN MTU - IP/TCP 头,否则写出的包超 MTU 会被丢弃
            val buffer = java.nio.ByteBuffer.allocate(1200)
            flog("readLoop 开始 ${PacketUtils.intToAddress(destinationAddress)}:$destinationPort")
            try {
                while (!closed) {
                    buffer.clear()
                    val n = ch.read(buffer)
                    if (n < 0) {
                        flog("readLoop EOF ${PacketUtils.intToAddress(destinationAddress)}:$destinationPort")
                        synchronized(this@TcpConnection) {
                            if (established) {
                                sendPacketLocked(TCP_FIN or TCP_ACK, null)
                            }
                        }
                        break
                    }
                    if (n > 0) {
                        buffer.flip()
                        val payload = ByteArray(n)
                        buffer.get(payload)
                        synchronized(this@TcpConnection) {
                            if (established) {
                                sendPacketLocked(TCP_ACK or TCP_PSH, payload)
                                flog("S→C size=$n seq=$mySeqToSend")
                            }
                        }
                    }
                }
            } catch (e: Exception) {
                // 连接被重置/关闭
            } finally {
                close()
            }
        }

        /** 在持有本连接锁的前提下,向客户端发送一个 TCP 段并推进序号 */
        private fun sendPacketLocked(flags: Int, payload: ByteArray?) {
            val pkt = PacketUtils.buildTcpPacket(
                sourceAddress = destinationAddress,
                destinationAddress = clientAddress,
                sourcePort = destinationPort,
                destinationPort = clientPort,
                sequenceNumber = mySeqToSend,
                acknowledgementNumber = clientAck,
                flags = flags,
                payload = payload,
            )
            writeToTun(pkt)
            mySeqToSend += (payload?.size ?: 0) + (if (flags and (TCP_SYN or TCP_FIN) != 0) 1 else 0)
        }

        fun close() {
            if (closed) return
            closed = true
            established = false
            try { channel?.close() } catch (_: Exception) {}
            tcpConnections.remove(tcpKeyForSelf())
        }

        private fun tcpKeyForSelf(): String =
            "tcp:$clientAddress:$clientPort->$destinationAddress:$destinationPort"
    }

    private fun extractTcpPayload(packet: ByteArray, ipHeaderLength: Int, tcpHeaderLength: Int): ByteArray {
        val offset = ipHeaderLength + tcpHeaderLength
        return if (offset < packet.size) packet.copyOfRange(offset, packet.size) else ByteArray(0)
    }

    // ---------------- UDP ----------------

    private fun handleUdp(packet: ByteArray, ipHeader: Ip4Header) {
        val udpHeader = PacketUtils.parseUdpHeader(packet, ipHeader.headerLength)
        val payloadOffset = ipHeader.headerLength + 8
        val payload = if (payloadOffset < packet.size) packet.copyOfRange(payloadOffset, packet.size) else ByteArray(0)

        // DNS 域名过滤(目标端口 53)
        if (udpHeader.destinationPort == 53) {
            val query = DnsUtils.extractQuery(payload)
            if (query != null && blocklist.isBlocked(query.name)) {
                val resp = DnsUtils.buildBlockedResponse(payload, query.qtype)
                val out = PacketUtils.buildUdpPacket(
                    sourceAddress = ipHeader.destinationAddress,
                    destinationAddress = ipHeader.sourceAddress,
                    sourcePort = udpHeader.destinationPort,
                    destinationPort = udpHeader.sourcePort,
                    payload = resp,
                )
                writeToTun(out)
                dnsBlocked++
                flog("拦截广告: ${query.name}")
                return
            }
        }

        val key = "udp:${ipHeader.sourceAddress}:${udpHeader.sourcePort}->${ipHeader.destinationAddress}:${udpHeader.destinationPort}"
        val conn = udpConnections.getOrPut(key) {
            UdpConnection(ipHeader.sourceAddress, udpHeader.sourcePort, ipHeader.destinationAddress, udpHeader.destinationPort)
        }
        conn.send(payload)
    }

    private inner class UdpConnection(
        private val clientAddress: Int,
        private val clientPort: Int,
        private val destinationAddress: Int,
        private val destinationPort: Int,
    ) {
        private val socket = DatagramSocket()
        @Volatile private var lastActivity = System.currentTimeMillis()
        @Volatile private var closed = false

        init {
            // 关键:让转发 socket 的流量绕过 VPN,否则会回环进自己的 TUN
            val prot = protect(socket)
            flog("UDP protect 结果=$prot ${PacketUtils.intToAddress(destinationAddress)}:${destinationPort}")
            thread(name = "udp-recv") {
                val buffer = ByteArray(32_768)
                val pkt = DatagramPacket(buffer, buffer.size)
                while (!closed) {
                    try {
                        socket.receive(pkt)
                        val payload = pkt.data.copyOf(pkt.length)
                        flog("UDP响应 ${payload.size}B 来自 ${PacketUtils.intToAddress(destinationAddress)}:${destinationPort}")
                        val out = PacketUtils.buildUdpPacket(
                            sourceAddress = destinationAddress,
                            destinationAddress = clientAddress,
                            sourcePort = destinationPort,
                            destinationPort = clientPort,
                            payload = payload,
                        )
                        writeToTun(out)
                        lastActivity = System.currentTimeMillis()
                    } catch (e: Exception) {
                        break
                    }
                }
            }
        }

        fun send(payload: ByteArray) {
            try {
                val address = InetAddress.getByAddress(intToBytes(destinationAddress))
                socket.send(DatagramPacket(payload, payload.size, address, destinationPort))
                lastActivity = System.currentTimeMillis()
            } catch (e: Exception) {
                Log.w(TAG, "UDP 发送失败: ${e.message}")
            }
        }

        fun isExpired(): Boolean = System.currentTimeMillis() - lastActivity > UDP_TIMEOUT_MS

        fun close() {
            if (closed) return
            closed = true
            try { socket.close() } catch (_: Exception) {}
        }
    }

    private fun cleanupExpiredUdp() {
        val iterator = udpConnections.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next()
            if (entry.value.isExpired()) {
                entry.value.close()
                iterator.remove()
            }
        }
    }

    // ---------------- 工具 ----------------

    private fun intToBytes(ip: Int): ByteArray = byteArrayOf(
        (ip ushr 24).toByte(), (ip ushr 16).toByte(), (ip ushr 8).toByte(), ip.toByte(),
    )

    private fun flog(msg: String) {
        if (!DEBUG) return
        Log.d(TAG, msg)
        try {
            File(filesDir, "vpn.log").appendText("${System.currentTimeMillis()} $msg\n")
        } catch (_: Exception) {}
    }

    private fun writeToTun(packet: ByteArray) {
        synchronized(writeLock) {
            try {
                tunOutput?.write(packet)
                tunOutput?.flush()
            } catch (e: Exception) {
                Log.w(TAG, "写 TUN 失败: ${e.message}")
            }
        }
    }

    private fun closeAllConnections() {
        tcpConnections.values.forEach { it.close() }
        tcpConnections.clear()
        udpConnections.values.forEach { it.close() }
        udpConnections.clear()
    }
}
