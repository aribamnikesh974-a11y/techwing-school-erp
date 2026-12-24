LOCAL TEST:  pip install -r requirements.txt
             DEV_MODE=1 python app.py      (OTPs print in the terminal; open http://localhost:5000)
LIVE:        set SECRET_KEY, SMTP_HOST, SMTP_USER, SMTP_PASS (leave DEV_MODE unset), serve over HTTPS, run ONE process.
D1:          npx wrangler d1 create school-erp
             npx wrangler d1 execute school-erp --remote --file=schema.sql
             then set CF_ACCOUNT_ID, D1_DATABASE_ID, CF_API_TOKEN (D1 edit permission)
AADHAAR:     AADHAAR_API_URL, AADHAAR_API_KEY (licensed KYC provider; adjust aadhaar_api() to its format)
WHATSAPP:    WA_TOKEN, WA_PHONE_ID, WA_API_VERSION (without these, a wa.me link opens your own WhatsApp)
