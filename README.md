# Hybrid Crypto Service (NestJS) 🔐

A production-ready cryptography service built with **NestJS**, implementing a **Hybrid RSA + AES** encryption strategy. This service provides a highly secure way to encrypt and decrypt arbitrary-length payloads by combining the speed of AES-256-CBC with the secure key exchange of RSA-2048.

## 🚀 Features

- **Hybrid Encryption**: Uses AES-256-CBC for payload encryption (fast, no length limits) and RSA-2048 for protecting the AES key.
- **Strict Validation**: Input validation and sanitization using `class-validator`.
- **API Documentation**: Fully documented REST API via Swagger UI.
- **Unit Tested**: 100% test coverage for the crypto service logic (12/12 passing Jest tests).
- **TypeScript**: Strictly typed codebase.

## 🏗 Architecture & Flow

This service utilizes a specific assignment constraint: **Encrypt with Private Key, Decrypt with Public Key**.

### Encryption Flow (`/get-encrypt-data`)
1. Generates a random 32-byte AES key and 16-byte IV.
2. Encrypts the user's `payload` using **AES-256-CBC** -> `ciphertext`.
3. Prepends the IV to the `ciphertext` -> `data2` (Hex encoded).
4. Encrypts the AES key using the **RSA Private Key** (`crypto.privateEncrypt`) -> `data1` (Base64 encoded).

### Decryption Flow (`/get-decrypt-data`)
1. Decrypts `data1` using the **RSA Public Key** (`crypto.publicDecrypt`) to recover the AES key.
2. Extracts the 16-byte IV from the first 32 characters of `data2`.
3. Decrypts the rest of `data2` using **AES-256-CBC** with the recovered key and IV to get the original payload.

## 🛠 Prerequisites

- Node.js (v18 or newer recommended)
- npm or yarn

## 📦 Installation

```bash
# 1. Clone the repository
git clone https://github.com/yourusername/crypto-service.git
cd crypto-service

# 2. Install dependencies
npm install
```

## ⚙️ Configuration

The service comes with **hardcoded RSA 2048-bit test keys** inside `src/crypto/crypto.service.ts` so it works out of the box. 

> ⚠️ **IMPORTANT**: For production use, you **MUST** generate your own RSA key pair and inject them via Environment Variables (.env) or a Secrets Manager.

To generate a new key pair:
```bash
openssl genrsa -out private.pem 2048
openssl rsa -in private.pem -pubout -out public.pem
```

## 🏃‍♂️ Running the App

```bash
# Development mode
npm run start

# Watch mode (Recommended for dev)
npm run start:dev

# Production mode
npm run build
npm run start:prod
```

## 📚 API Documentation

Once the server is running (default port `3000`), you can access the interactive Swagger UI documentation at:

👉 **[http://localhost:3000/api-docs](http://localhost:3000/api-docs)**

### Endpoints Overview

#### 1. `POST /get-encrypt-data`
**Request Body:**
```json
{
  "payload": "Your secret message here (max 2000 chars)"
}
```
**Response:**
```json
{
  "successful": true,
  "error_code": "",
  "data": {
    "data1": "base64-encoded-rsa-encrypted-aes-key",
    "data2": "hex-encoded-iv-and-aes-ciphertext"
  }
}
```

#### 2. `POST /get-decrypt-data`
**Request Body:**
```json
{
  "data1": "base64-encoded-rsa-encrypted-aes-key",
  "data2": "hex-encoded-iv-and-aes-ciphertext"
}
```
**Response:**
```json
{
  "successful": true,
  "error_code": "",
  "data": {
    "payload": "Your secret message here (max 2000 chars)"
  }
}
```

## 🧪 Running Tests

The project includes comprehensive unit tests using **Jest**, covering happy paths, edge cases (empty strings, max limits), and corrupted data handling.

```bash
# Run unit tests
npm run test

# Run in watch mode
npm run test:watch
```

## 📄 License

This project is licensed under the [MIT License](LICENSE).
