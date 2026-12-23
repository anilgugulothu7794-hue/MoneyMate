package com.moneymate.mobile

data class TokenRequest(val email:String,val password:String,val device_name:String="MoneyMate Android")
data class TokenResponse(val token:String,val user_name:String)
data class TransactionRequest(val kind:String,val amount:Double,val source_app:String,val merchant:String,val txn_date:String,val fingerprint:String)
data class ApiResult(val id:Int?=null,val status:String?=null,val message:String?=null,val error:String?=null)
data class PendingItem(val id:Int,val status:String,val source_app:String,val merchant:String,val amount:Double,val kind:String,val txn_date:String)
data class PendingResponse(val transactions:List<PendingItem> = emptyList())
data class ParsedPayment(val kind:String,val amount:Double,val merchant:String,val date:String,val reference:String?,val sourceApp:String)
