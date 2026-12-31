# AMS Smart Door Backend API

Node.js + Express + WebSocket + MongoDB (with automatic in-memory fallback when `MONGO_URI` is unset) backend for **AMS Smart Door** (ESP32 IoT Glass Door Access Control System).

## Endpoints
- `GET /health` — Health & database status
- `POST /api/auth/login` & `POST /api/auth/register` — JWT authentication
- `GET /api/door/status` & `GET /api/door/bootstrap` — Live lock & sensor status
- `POST /api/door/unlock` & `POST /api/door/lock` — Remote lock/unlock
- `POST /api/pins/update` & `POST /api/pins/verify` — Scrypt-hashed PIN management
- `GET/POST/PATCH/DELETE /api/users` — Role-based user management
- `GET/POST/DELETE /api/guest-pins` — Time/usage-limited guest PINs
- `GET /api/history` & `GET/POST/DELETE /api/notifications` — Logs & alerts
- `PUT /api/device/wifi` & `PUT /api/device/settings` — Device config
- `POST /api/esp32/heartbeat`, `/api/esp32/verify-pin`, `/api/esp32/event` — ESP32 / Wokwi API
- `WS /ws/door` — Real-time telemetry WebSocket

## Local Run
```bash
npm install
npm start
```

## Render Deploy
- Build Command: `npm install`
- Start Command: `npm start`
- Health Check Path: `/health`
- Optional Env Var: `MONGO_URI` (MongoDB Atlas connection string)
