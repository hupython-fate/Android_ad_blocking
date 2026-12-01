package com.example.adblock

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import com.example.adblock.vpn.AdBlockVpnService

/**
 * 主界面:VPN 开关(透明转发阶段)。
 * 后续阶段会扩展:拦截统计、黑名单管理、按 App 开关等。
 */
class MainActivity : Activity() {

    private companion object {
        const val VPN_REQUEST_CODE = 1
    }

    private lateinit var statusView: TextView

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
            setPadding(0, 24, 0, 24)
        }
        layout.addView(statusView)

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
        statusView.text = "状态:已开启(透明转发中)"
    }

    private fun stopVpn() {
        stopService(Intent(this, AdBlockVpnService::class.java))
        statusView.text = "状态:未开启"
    }
}
