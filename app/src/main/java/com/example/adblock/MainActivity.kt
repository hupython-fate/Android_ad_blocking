package com.example.adblock

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.Button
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
    private lateinit var blocklistView: TextView
    private val handler = Handler(Looper.getMainLooper())

    private val pollRunnable = object : Runnable {
        override fun run() {
            updateStats()
            handler.postDelayed(this, 2000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        statusView = findViewById(R.id.status)
        statsView = findViewById(R.id.stats)
        blocklistView = findViewById(R.id.blocklistInfo)

        findViewById<Button>(R.id.startButton).setOnClickListener { prepareVpn() }
        findViewById<Button>(R.id.stopButton).setOnClickListener { stopVpn() }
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
        statusView.text = getString(R.string.status_on)
    }

    private fun stopVpn() {
        AdBlockVpnService.instance?.disconnect()
        stopService(Intent(this, AdBlockVpnService::class.java))
        statusView.text = getString(R.string.status_off)
        updateStats()
    }

    private fun updateStats() {
        statsView.text = getString(
            R.string.stats_format,
            AdBlockVpnService.dnsBlocked,
            AdBlockVpnService.sniBlocked,
            AdBlockVpnService.dotBlocked,
        )
        val size = AdBlockVpnService.blocklistSize
        blocklistView.text = if (size > 0) {
            getString(R.string.blocklist_size, size)
        } else {
            getString(R.string.blocklist_loading)
        }
    }
}
