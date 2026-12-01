package com.example.adblock.net

/**
 * TLS 报文解析,用于从 ClientHello 中提取 SNI(服务器名称)。
 * 仅处理「单个 TLS record 内完整 ClientHello」的情况;
 * 若 ClientHello 被 TCP 分片则返回 null(由调用方决定放行)。
 */
object TlsUtils {

    private const val CONTENT_TYPE_HANDSHAKE = 22
    private const val HANDSHAKE_TYPE_CLIENT_HELLO = 1
    private const val EXT_SERVER_NAME = 0

    /** 从 ClientHello 数据中提取 SNI(小写),失败返回 null */
    fun extractSni(data: ByteArray): String? {
        if (data.size < 5) return null
        // TLS record 头
        if ((data[0].toInt() and 0xFF) != CONTENT_TYPE_HANDSHAKE) return null
        val recordLen = ((data[3].toInt() and 0xFF) shl 8) or (data[4].toInt() and 0xFF)
        if (data.size < 5 + recordLen) return null // record 不完整

        var i = 5
        // Handshake 头
        if (data.size < i + 4) return null
        if ((data[i].toInt() and 0xFF) != HANDSHAKE_TYPE_CLIENT_HELLO) return null
        val handshakeLen = ((data[i + 1].toInt() and 0xFF) shl 16) or
            ((data[i + 2].toInt() and 0xFF) shl 8) or
            (data[i + 3].toInt() and 0xFF)
        i += 4
        val helloEnd = i + handshakeLen
        if (data.size < helloEnd) return null

        // ClientHello:版本(2)+ 随机数(32)
        i += 2 + 32
        // Session ID
        if (i >= helloEnd) return null
        val sessionIdLen = data[i].toInt() and 0xFF
        i += 1 + sessionIdLen
        // 密码套件
        if (i + 2 > helloEnd) return null
        val cipherLen = ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
        i += 2 + cipherLen
        // 压缩方法
        if (i >= helloEnd) return null
        val compLen = data[i].toInt() and 0xFF
        i += 1 + compLen
        // 扩展
        if (i + 2 > helloEnd) return null
        val extLen = ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
        i += 2
        val extEnd = i + extLen
        if (extEnd > helloEnd) return null

        // 遍历扩展找 server_name(0)
        while (i + 4 <= extEnd) {
            val type = ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            val len = ((data[i + 2].toInt() and 0xFF) shl 8) or (data[i + 3].toInt() and 0xFF)
            val body = i + 4
            if (body + len > extEnd) return null
            if (type == EXT_SERVER_NAME) {
                if (len < 5) return null
                val nameType = data[body + 2].toInt() and 0xFF
                if (nameType == 0) { // host_name
                    val nameLen = ((data[body + 3].toInt() and 0xFF) shl 8) or (data[body + 4].toInt() and 0xFF)
                    if (body + 5 + nameLen > body + len) return null
                    return String(data, body + 5, nameLen, Charsets.US_ASCII).lowercase()
                }
            }
            i = body + len
        }
        return null
    }
}
