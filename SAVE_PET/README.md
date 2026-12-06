# SAVE PET

A Flask + SQLite pet identification and care-record website.

## Features retained and updated
- Separate Owner Login and Admin Login pages.
- Public owner registration; admin registration is not public.
- Six provisioned administrator accounts in the included database.
- Owner dashboard with Add Pet, own-pet access checks, edit/delete and ownership transfer.
- Unique QR token and server-generated, high-error-correction PNG QR code for every pet; QR can be downloaded from its profile.
- Scanning a pet's QR opens that pet's public profile, including its basic details, vaccination records and owner contact number.
- Per-pet vaccination records with given date, next due date, notes, add/edit/delete and status display.
- Password recovery using one-time recovery codes.
- Latest browser-shared location saving (not continuous GPS collar tracking).
- Contact form, admin message inbox, light responsive interface and success/error toast notifications.

## Run on Windows (PowerShell)
Open a terminal in the folder containing `app.py`:

```powershell
py -m venv .venv
.venv\Scripts\activate
py -m pip install -r requirements.txt
py app.py
```

Open http://127.0.0.1:5000

For later runs:
```powershell
.venv\Scripts\activate
py app.py
```

## Administrator logins
The six accounts are provisioned in `save_pet.db`. Use the usernames and passwords shared with the project owner. Do not run `setup_admins.py` against a database that already has admin accounts; it intentionally refuses to create duplicates.

## Important deployment notes
- Change `SECRET_KEY` to a long random secret before deployment.
- Set `SAVE_PET_CONTACT_PHONE` to configure the footer phone number.
- The QR code encodes the public pet-profile URL. For testing with a phone on the same Wi-Fi, open SAVE PET using your computer's LAN IP address (not localhost) and run Flask with host=0.0.0.0; both devices must be on the same network. For scanning from anywhere, deploy the app to a public HTTPS domain and generate/download the QR codes from that deployed site. A QR made from localhost will not work on another device.
- Browser location is a one-time location shared by the owner, not live collar GPS. Hardware GPS integration requires the collar device and backend telemetry.
- WhatsApp reminders open a prefilled share link; automatic WhatsApp delivery requires WhatsApp Business API integration.
- Vaccination due dates should be entered according to a veterinarian's advice.
