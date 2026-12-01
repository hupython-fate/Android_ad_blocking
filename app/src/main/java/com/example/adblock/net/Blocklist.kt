package com.example.adblock.net

import java.io.InputStream

/**
 * 广告域名黑名单(支持子域名匹配)。
 * 默认内置少量域名作兜底;启动时从 assets/blocklist.txt 加载完整列表(约 10 万条)。
 */
class Blocklist {

    @Volatile private var domains: Set<String> = HashSet(DEFAULT)

    /** 从流加载(每行一个域名),完成后原子替换,线程安全 */
    fun loadFromStream(input: InputStream) {
        val set = HashSet<String>(domains)
        input.bufferedReader().useLines { lines ->
            lines.forEach { line ->
                val d = line.trim().lowercase()
                if (d.isNotEmpty() && !d.startsWith("#") && !d.startsWith("0.0.0.0")) {
                    set.add(d)
                }
            }
        }
        domains = set
    }

    /** 判断主机名是否命中黑名单(含其任意父域) */
    fun isBlocked(host: String): Boolean {
        val set = domains
        var d = host.lowercase()
        while (true) {
            if (d in set) return true
            val dot = d.indexOf('.')
            if (dot < 0) return false
            d = d.substring(dot + 1)
        }
    }

    val size: Int get() = domains.size

    companion object {
        /** 内置的少量默认域名(完整列表加载前的兜底) */
        val DEFAULT: List<String> = listOf(
            "doubleclick.net",
            "googleadservices.com",
            "googlesyndication.com",
            "adservice.google.com",
            "adnxs.com",
            "pubmatic.com",
            "taboola.com",
            "criteo.com",
            "umeng.com",
        )
    }
}
