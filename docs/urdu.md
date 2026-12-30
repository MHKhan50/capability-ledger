# Capability Ledger: Roman Urdu guide

**Masla:** ek AI agent doosre agent ko kaam deta hai, aur woh kisi tool (email, documents, payments) ko chalata hai. Sawal yeh hai ke kaun kis kaam ki ijazat rakhta hai, aur ijazat aage dene mein ghalti ya hamla kaise roka jaye.

**Asaan misaal:** daftar mein manager apni chaabi ka ek hissa assistant ko deta hai. Assistant sirf wohi kamra khol sakta hai jo manager ke paas hai, aur sirf utni der jitni manager ki chaabi chalti hai. Manager ki chaabi wapas li jaye to assistant wali bhi foran band.

**Is repo mein:**

- `runtime.Ledger`: har ijazat, us ka aage dena aur wapas lena ek hash chain mein likha jata hai; chhed-chhaad ho to `capledger verify` pakar leta hai.
- Ijazat aage dena sirf chhoti karke: scope aur expiry kabhi barh nahi sakte.
- Wapas lena (revoke) poori zanjeer tak foran pohanchta hai.
- `runtime.mint`: signed token jo sirf usi agent ke kaam aata hai; caveat jod kar chhota kiya ja sakta hai, hataya nahi ja sakta.
- `capledger stale`: woh ijazaten jo 30 din se istemal nahi huin.
- `capledger oauth`: Google ya Microsoft ki consent asal mein kya deti hai.
- `capledger prove`: chhoti duniyaon ki har mumkin tarteeb mein hifazat ke usool jaanchta hai.
