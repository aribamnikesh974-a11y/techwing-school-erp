#!/bin/bash
set -e
APP=/home/ubuntu/techwing-school-erp
D=techwingserp.duckdns.org
sudo apt install -y python3-venv
python3 -m venv /home/ubuntu/venv
/home/ubuntu/venv/bin/pip install flask gunicorn
read -p "Gmail address: " U
read -s -p "Gmail App Password (hidden): " P; echo
read -s -p "Turnstile secret key (Enter to skip): " T; echo
(umask 077; printf 'SMTP_USER=%s\nSMTP_PASSWORD=%s\nTURNSTILE_SECRET=%s\n' "$U" "${P// /}" "$T" > /home/ubuntu/erp.env)
sudo tee /etc/systemd/system/techwing-erp.service >/dev/null <<UNIT
[Unit]
Description=Tech Wing School ERP
After=network.target
[Service]
User=ubuntu
WorkingDirectory=$APP
EnvironmentFile=/home/ubuntu/erp.env
ExecStart=/home/ubuntu/venv/bin/gunicorn -w 2 -b 127.0.0.1:8000 app:app
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
sudo tee /etc/nginx/snippets/erp.conf >/dev/null <<'NGINX'
location ~ ^/(api/|dashboard$|punch$|logout$) {
    proxy_pass http://127.0.0.1:8000;
    proxy_set_header Host $host;
}
NGINX
F=/etc/nginx/sites-available/default
grep -q snippets/erp.conf $F || sudo sed -i "/server_name $D;/a include snippets/erp.conf;" $F
sudo nginx -t
sudo systemctl daemon-reload
sudo systemctl enable techwing-erp
sudo systemctl restart techwing-erp
sudo systemctl reload nginx
echo "Setup finished"
