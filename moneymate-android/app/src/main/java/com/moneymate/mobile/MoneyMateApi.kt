package com.moneymate.mobile

import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.Header
import retrofit2.http.POST

interface MoneyMateApi {
 @POST("api/mobile/auth/token") suspend fun login(@Body request:TokenRequest):TokenResponse
 @POST("api/mobile/transactions") suspend fun submit(@Header("Authorization") bearer:String,@Body request:TransactionRequest):ApiResult
 @GET("api/mobile/transactions?status=pending") suspend fun pending(@Header("Authorization") bearer:String):PendingResponse
}
object ApiFactory {
 fun create(baseUrl:String):MoneyMateApi {
  require(baseUrl.startsWith("https://") || baseUrl.startsWith("http://10.0.2.2")) { "Use HTTPS (emulator localhost may use http://10.0.2.2)." }
  require(baseUrl.endsWith('/')) { "Server URL must end with /" }
  return Retrofit.Builder().baseUrl(baseUrl).addConverterFactory(GsonConverterFactory.create()).build().create(MoneyMateApi::class.java)
 }
 fun prefs(context:Context)=EncryptedSharedPreferences.create(context,"moneymate_secure",MasterKey.Builder(context).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM)
}
