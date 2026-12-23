package com.moneymate.mobile

import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.security.MessageDigest

class UpiNotificationService:NotificationListenerService() {
 override fun onNotificationPosted(sbn:StatusBarNotification) {
  if(!ApiFactory.prefs(this).getBoolean("consent",false)) return
  val pkg=sbn.packageName
  if(PaymentParser.supportedName(pkg)==null) return
  val extras=sbn.notification.extras
  val title=extras.getCharSequence("android.title")?.toString().orEmpty()
  val body=extras.getCharSequence("android.text")?.toString().orEmpty()
  val parsed=PaymentParser.parse(pkg,"$title $body",sbn.postTime) ?: return
  val rawKey=listOf(pkg,parsed.kind,parsed.amount.toString(),parsed.merchant,parsed.date,parsed.reference.orEmpty()).joinToString("|")
  val fingerprint=MessageDigest.getInstance("SHA-256").digest(rawKey.toByteArray()).joinToString(""){"%02x".format(it)}
  val prefs=ApiFactory.prefs(this); val token=prefs.getString("token",null) ?: return
  val server=prefs.getString("server",null) ?: return
  CoroutineScope(Dispatchers.IO).launch {
   runCatching { ApiFactory.create(server).submit("Bearer $token",TransactionRequest(parsed.kind,parsed.amount,parsed.sourceApp,parsed.merchant,parsed.date,fingerprint)) }
    .onSuccess { prefs.edit().putString("last_result",if(it.status=="duplicate") "Duplicate ignored" else "Sent for approval").apply() }
    .onFailure { prefs.edit().putString("last_result",if(it.message?.contains("401")==true) "Session expired: sign in again" else "Sync failed: check server and network").apply() }
  }
 }
}
