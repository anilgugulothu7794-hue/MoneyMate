package com.moneymate.mobile

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object PaymentParser {
 private val supported=mapOf("com.phonepe.app" to "PhonePe","com.google.android.apps.nbu.paisa.user" to "Google Pay","net.one97.paytm" to "Paytm")
 fun supportedName(pkg:String)=supported[pkg]
 fun parse(pkg:String,text:String?,time:Long):ParsedPayment? {
  val app=supported[pkg] ?: return null
  val safe=text?.take(1200)?.replace('\n',' ') ?: return null
  if(Regex("(?i)\\b(otp|one.time password|password|verification code)\\b").containsMatchIn(safe)) return null
  val amount=Regex("(?i)(?:₹|rs\\.?|inr)\\s*([0-9][0-9,]*(?:\\.[0-9]{1,2})?)").find(safe)?.groupValues?.get(1)?.replace(",","")?.toDoubleOrNull() ?: return null
  val s=safe.lowercase(Locale.ROOT)
  val kind=when {
   listOf("received","credited","you got","deposited").any(s::contains)->"income"
   listOf("paid","payment successful","debited","sent","spent").any(s::contains)->"expense"
   else->return null
  }
  if(listOf("failed","pending","processing","declined","reversed").any(s::contains)) return null
  val merchant=Regex("(?i)\\b(?:to|from)\\s+([\\p{L}0-9 .&_-]{2,60}?)(?:\\s+(?:on|via|ref|upi)|[.!]|$)").find(safe)?.groupValues?.get(1)?.trim().orEmpty().take(120)
  val ref=Regex("(?i)(?:utr|ref(?:erence)?(?: no)?)[\\s:#-]*([A-Z0-9]{6,24})").find(safe)?.groupValues?.get(1)
  val date=SimpleDateFormat("yyyy-MM-dd",Locale.US).format(Date(time))
  return ParsedPayment(kind,amount,merchant,date,ref,app)
 }
}
