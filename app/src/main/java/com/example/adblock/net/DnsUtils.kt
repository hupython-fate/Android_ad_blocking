package com.example.adblock.net

/** 解析出的 DNS 查询信息 */
data class DnsQuery(val name: String, val qtype: Int)

/**
 * DNS 报文解析与响应构造(用于广告域名拦截)。
 * 只处理标准单问题查询(QDCOUNT=1)。
 */
object DnsUtils {

    const val TYPE_A = 1
    const val TYPE_AAAA = 28

    /** 从 DNS 查询报文中提取域名与查询类型,失败返回 null */
    fun extractQuery(payload: ByteArray): DnsQuery? {
        // DNS 头 12 字节 + QNAME(至少 1 字节长度 + 0 结尾)+ QTYPE(2)+ QCLASS(2)
        if (payload.size < 17) return null
        val qdcount = ((payload[4].toInt() and 0xFF) shl 8) or (payload[5].toInt() and 0xFF)
        if (qdcount != 1) return null

        // 解析 QNAME(点分标签序列,0x00 结尾)
        val sb = StringBuilder()
        var i = 12
        var first = true
        while (i < payload.size) {
            val len = payload[i].toInt() and 0xFF
            if (len == 0) {
                i++
                break
            }
            if (len and 0xC0 != 0) return null // 不支持压缩指针(查询里不应出现)
            if (i + 1 + len > payload.size) return null
            if (!first) sb.append('.')
            sb.append(String(payload, i + 1, len, Charsets.US_ASCII))
            first = false
            i += 1 + len
        }
        val name = sb.toString().lowercase()
        if (name.isEmpty()) return null
        if (i + 4 > payload.size) return null // QTYPE + QCLASS
        val qtype = ((payload[i].toInt() and 0xFF) shl 8) or (payload[i + 1].toInt() and 0xFF)
        return DnsQuery(name, qtype)
    }

    /**
     * 构造「拦截响应」:把域名解析为 0.0.0.0(A)/ ::(AAAA)。
     * 对其它类型返回 NODATA(空应答)。
     */
    fun buildBlockedResponse(query: ByteArray, qtype: Int): ByteArray {
        val rdataLength = when (qtype) {
            TYPE_A -> 4
            TYPE_AAAA -> 16
            else -> 0 // NODATA
        }
        val answerLength = if (rdataLength > 0) 12 + rdataLength else 0
        val resp = ByteArray(query.size + answerLength)
        System.arraycopy(query, 0, resp, 0, query.size) // 复制头 + 问题段

        // 标志位:QR=1(响应)、RA=1,保留查询的 RD 位
        val flags = ((query[2].toInt() and 0xFF) shl 8) or (query[3].toInt() and 0xFF)
        val respFlags = (flags and 0x0100) or 0x8080
        resp[2] = (respFlags ushr 8).toByte()
        resp[3] = (respFlags and 0xFF).toByte()

        if (rdataLength > 0) {
            resp[6] = 0; resp[7] = 1 // ANCOUNT = 1
            val a = query.size
            resp[a] = 0xC0.toByte(); resp[a + 1] = 0x0C // 名字指针 → 偏移 12 的 QNAME
            resp[a + 2] = (qtype ushr 8).toByte(); resp[a + 3] = qtype.toByte() // TYPE
            resp[a + 4] = 0; resp[a + 5] = 1 // CLASS IN
            resp[a + 6] = 0; resp[a + 7] = 0; resp[a + 8] = 0; resp[a + 9] = 60 // TTL
            resp[a + 10] = (rdataLength ushr 8).toByte(); resp[a + 11] = rdataLength.toByte()
            // RDATA 保持全 0(0.0.0.0 或 ::),即已拦截
        } else {
            resp[6] = 0; resp[7] = 0 // ANCOUNT = 0(NODATA)
        }
        return resp
    }
}
