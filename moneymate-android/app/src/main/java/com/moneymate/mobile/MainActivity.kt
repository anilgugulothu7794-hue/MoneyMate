package com.moneymate.mobile

import android.content.ComponentName
import android.content.Intent
import android.provider.Settings
import android.service.notification.NotificationListenerService
import android.service.notification.NotificationListenerService.requestRebind
import android.text.InputType
import android.os.Bundle
import android.widget.*
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.NotificationManagerCompat
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch

class MainActivity:AppCompatActivity() {
 private lateinit var prefs:android.content.SharedPreferences
 private lateinit var status:TextView
 private lateinit var server:EditText
 private lateinit var email:EditText
 private lateinit var password:EditText
 private lateinit var consent:CheckBox
 override fun onCreate(savedInstanceState:Bundle?) { super.onCreate(savedInstanceState); prefs=ApiFactory.prefs(this); render() }
 private fun render() {
  val root=LinearLayout(this).apply { orientation=LinearLayout.VERTICAL; setPadding(28,30,28,24) }
  root.addView(TextView(this).apply { text="MoneyMate UPI Tracker"; textSize=25f })
  root.addView(TextView(this).apply { text="Only transaction-like notifications from PhonePe, Google Pay and Paytm are parsed on this device. Raw notification text is not saved. Parsed details are sent to your MoneyMate server for your review; they remain pending until you approve them."; setPadding(0,16,0,16) })
  server=EditText(this).apply { hint="Flask server URL (https://host/)"; setText(prefs.getString("server", "")); inputType=InputType.TYPE_TEXT_VARIATION_URI }
  email=EditText(this).apply { hint="MoneyMate email"; setText(prefs.getString("email", "")); inputType=InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS }
  password=EditText(this).apply { hint="Password"; inputType=InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD }
  root.addView(server); root.addView(email); root.addView(password)
  root.addView(Button(this).apply { text="Connect to MoneyMate"; setOnClickListener { connect() } })
  consent=CheckBox(this).apply { text="I consent to parsing supported payment notifications and sending parsed transaction details to my server"; isChecked=prefs.getBoolean("consent",false); setOnCheckedChangeListener { _,v->prefs.edit().putBoolean("consent",v).apply(); showState() } }
  root.addView(consent)
  root.addView(Button(this).apply { text="Open notification access settings"; setOnClickListener { startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)) } })
  root.addView(Button(this).apply { text="Refresh status and pending items"; setOnClickListener { refreshPending() } })
  root.addView(Button(this).apply { text="Disconnect"; setOnClickListener { prefs.edit().remove("token").putBoolean("consent",false).apply(); consent.isChecked=false; showState() } })
  status=TextView(this).apply { setPadding(0,18,0,0) }; root.addView(status); setContentView(ScrollView(this).apply { addView(root) }); showState()
 }
 private fun hasListenerAccess():Boolean { val enabled=NotificationManagerCompat.getEnabledListenerPackages(this); return enabled.contains(packageName) }
 private fun showState() { val connected=prefs.contains("token"); status.text="Notification access: ${if(hasListenerAccess()) "Enabled" else "Not enabled"}\nAPI connection: ${if(connected) "Signed in" else "Not connected"}\nConsent: ${if(prefs.getBoolean("consent",false)) "On" else "Off"}\n${prefs.getString("last_result","") ?: ""}" }
 private fun connect() {
  val base=server.text.toString().trim(); val mail=email.text.toString().trim(); val pass=password.text.toString()
  lifecycleScope.launch { try { val api=ApiFactory.create(base); val result=api.login(TokenRequest(mail,pass)); prefs.edit().putString("server",base).putString("email",mail).putString("token",result.token).apply(); password.text.clear(); showState() } catch(e:Exception) { status.text="Connection failed: ${e.message ?: "check server URL, credentials and network"}" } }
 }
 private fun refreshPending() {
  val token=prefs.getString("token",null); val base=prefs.getString("server",null)
  if(token==null||base==null) { status.text="Sign in to load pending transactions."; return }
  lifecycleScope.launch { try { val items=ApiFactory.create(base).pending("Bearer $token").transactions; status.text="Notification access: ${if(hasListenerAccess()) "Enabled" else "Not enabled"}\nAPI connection: Connected\nPending for dashboard approval: ${items.size}\n"+items.take(8).joinToString("\n"){ "${it.txn_date} · ${it.source_app} · ${it.kind} · ₹${it.amount} · ${it.merchant} (${it.status})" } } catch(e:Exception) { status.text="Could not load pending items: ${e.message ?: "check connection"}" } }
 }
}
