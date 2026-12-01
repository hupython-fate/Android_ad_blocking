package com.example.adblock

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import com.example.adblock.vpn.AdBlockVpnService

/**
 * 主界面:VPN 开关 + 拦截统计。
 */
class MainActivity : Activity() {

    private companion object {
        const val VPN_REQUEST_CODE = 1
    }

    private lateinit var statusView: TextView
    private lateinit var statsView: TextView
    private val handler = Handler(Looper.getMainLooper())

    private val pollRunnable = object : Runnable {
        override fun run() {
            updateStats()
            handler.postDelayed(this, 2000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 96, 48, 48)
        }

        val title = TextView(this).apply {
            text = "AdBlock 广告屏蔽"
            textSize = 22f
        }
        layout.addView(title)

        statusView = TextView(this).apply {
            text = "状态:未开启"
            textSize = 16f
            setPadding(0, 24, 0, 8)
        }
        layout.addView(statusView)

        statsView = TextView(this).apply {
            text = "DNS拦截: 0 | SNI拦截: 0 | DoT阻断: 0"
            textSize = 14f
            setPadding(0, 0, 0, 24)
        }
        layout.addView(statsView)

        val startButton = Button(this).apply {
            text = "开启广告屏蔽(VPN)"
        }
        startButton.setOnClickListener { prepareVpn() }
        layout.addView(startButton)

        val stopButton = Button(this).apply {
            text = "关闭"
        }
        stopButton.setOnClickListener { stopVpn() }
        layout.addView(stopButton)

        setContentView(layout)
    }

    override fun onResume() {
        super.onResume()
        updateStats()
        handler.postDelayed(pollRunnable, 2000)
    }

    override fun onPause() {
        super.onPause()
        handler.removeCallbacks(pollRunnable)
    }

    private fun prepareVpn() {
        val intent = VpnService.prepare(this)
        if (intent != null) {
            startActivityForResult(intent, VPN_REQUEST_CODE)
        } else {
            startVpn()
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_REQUEST_CODE && resultCode == RESULT_OK) {
            startVpn()
        }
    }

    private fun startVpn() {
        startService(Intent(this, AdBlockVpnService::class.java))
        statusView.text = "状态:已开启"
    }

    private fun stopVpn() {
        AdBlockVpnService.instance?.disconnect()
        stopService(Intent(this, AdBlockVpnService::class.java))
        statusView.text = "状态:未开启"
        updateStats()
    }

    private fun updateStats() {
        statsView.text =
            "DNS拦截: ${AdBlockVpnService.dnsBlocked} | SNI拦截: ${AdBlockVpnService.sniBlocked} | DoT阻断: ${AdBlockVpnService.dotBlocked}"
    }
}
