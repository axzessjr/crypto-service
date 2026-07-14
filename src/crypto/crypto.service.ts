import { Injectable, Logger } from '@nestjs/common';
import * as crypto from 'crypto';

/**
 * RSA 2048-bit key pair แบบ hardcode สำหรับ testing/demo เท่านั้น
 * ใน production ควร load จาก environment variables,
 * secrets manager, หรือ PEM files บน disk
 *
 * สร้างจาก: https://cryptotools.net/rsagen (2048-bit)
 */
const RSA_PRIVATE_KEY = `-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAsoQWz9Pvs7JtzGou1028US1x/p7qZArwPgb6SoZk4BUq2K7I
W+6Ej9/Umet6iSdStCwV0fbMxQspXCZ8nm3Pi18dxpfm8EbsG7jq+WxfpPe+PUtz
Qy1AhL1snZ5QXRT/pSAAVSitaGPuJ0/BeEbJ1Y1KDY/sxM+5f3YwDL826nc1o5Ka
0ZYBOI/gcvfaokm72AnqG661oIEl161f5E5gQhMNBOvr+d0QKtWtnTtMYdpeU6+B
d6veCpckAqXi+NC+z4X8uHXB2+gQtjfJIcR7SNr9r5RtgVhvNNnMOyI1ejMFGJHE
BkOK+JsS0UwtLG4ptDsyY+3vpdbyxkoZkfepFQIDAQABAoIBACtM592cWjmbr49U
OC1oQSPtoodw04jVsGVTOvXFuIU0DTMG3jmSVtwxHjgBirTm8WQbh2Vo+E1ZQjyE
Z1jkaOG0/ht0MAObKF0nEvPSKjbxEtd6TCiAuvQXoFdxFawmUkYix4HgfoNiLdui
OFrszLs8bLhybytj+Wol6EzHOtJPFV+Qlq+r4hCXOK2XKEhpYvm2dNABS0PZskkb
dj+TKije3FjEhVbqlcTEbqWwJT9IdXlBOa1G90OVe3qneIOxvi2oet6x6Pu0lRhD
VHrG1MljWJRmnLPXetGXSlhDEbzMW1oPSN+SfBWcy6SdDRd99/8IsxtlrJqcFNKI
/yia1zECgYEA2LhlGB3DT3zLTe/18BcWaSwoYLxIwSBkXFV63BhBqv663sySROSI
CZ7ZN2HiRpK3mVrsUASbXhSIX1zhHwRYcOA9HAFhxoLBFw1AMVxkdrFc+zC3wVV7
xO2maUTrE+WiveJkSx1UGnu5YJ//HymicDykYUMagg3o+uYp1WqkAO0CgYEA0t8N
TFSfQPTUEXjXISLDHnGoT120or7KXzEmKk46qFSyRZffzogRSdcqT9JJln+LsSj/
05QE89aDgZyZHMROZ0a2MUYBkmdOh8H4WIlG/8PZWmd948egbMZwI/5djkT/2HC/
Dhv84kUyAOMYk3MMiTHhCe0UIniSXmq80eBzy8kCgYEA0BpIoR67VFGeG4nHnLNe
xsErSLCkICcNmAhRAJWeQSd3o8fG0Lat1qcdJ+wrTt9Fw9GmR7QUyQNobEIQvir7
DfCVXZYKIIegCJWlxYBVzA/GHEKMwO5n+hLGECGopiOE4VdKPUK9ZuzVdm5Mmczt
+V6R7f90rdvTk1F+bDuJnoUCgYAGxrgsrcN4WOW/sfxnyjAu+EQKWN6HJE5ohLHP
RjhIVIBuEBVXE7RKhSmM6xsGRQ7+IG0oJWeLVmdfcOLSs9Q5KWKNbsx6Ieu6HReX
8MFhUq/XYd//w9h55l6QKYpkGf+GuwjIsUmNE+ApeyK9CkNq3Tl4EjBFc05wzklH
DUlrUQKBgGDFaMXYvr8o84Qig35kK+66ZnInBy3+p5pQvoGbUC1kbyC+dYax/NSd
085v3UWT2E6ST2q3Trp8BPNr2hvOxWub+DrpfGVQ5AUj+dZeunwsSCkw4qpiFBX1
nC/8fNHBUqVv/4wjiXSjF+HewW94PviQPk7fFddWPidWdhjVqi9/
-----END RSA PRIVATE KEY-----`;

const RSA_PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsoQWz9Pvs7JtzGou1028
US1x/p7qZArwPgb6SoZk4BUq2K7IW+6Ej9/Umet6iSdStCwV0fbMxQspXCZ8nm3P
i18dxpfm8EbsG7jq+WxfpPe+PUtzQy1AhL1snZ5QXRT/pSAAVSitaGPuJ0/BeEbJ
1Y1KDY/sxM+5f3YwDL826nc1o5Ka0ZYBOI/gcvfaokm72AnqG661oIEl161f5E5g
QhMNBOvr+d0QKtWtnTtMYdpeU6+Bd6veCpckAqXi+NC+z4X8uHXB2+gQtjfJIcR7
SNr9r5RtgVhvNNnMOyI1ejMFGJHEBkOK+JsS0UwtLG4ptDsyY+3vpdbyxkoZkfep
FQIDAQAB
-----END PUBLIC KEY-----`;

/** AES-256-CBC ต้องการ key ขนาด 32 bytes และ IV ขนาด 16 bytes */
const AES_ALGORITHM = 'aes-256-cbc';
const AES_KEY_LENGTH = 32;
const AES_IV_LENGTH = 16;

/**
 * รูปแบบ response มาตรฐานสำหรับทั้ง encrypt และ decrypt endpoints
 */
export interface CryptoResponse<T> {
    successful: boolean;
    error_code: string;
    data: T | null;
}

@Injectable()
export class CryptoService {
    private readonly logger = new Logger(CryptoService.name);
    private readonly privateKey: string;
    private readonly publicKey: string;

    constructor() {
        this.privateKey = RSA_PRIVATE_KEY;
        this.publicKey = RSA_PUBLIC_KEY;
    }

    /**
     * เข้ารหัส plaintext payload โดยใช้ hybrid RSA + AES encryption
     *
     * ขั้นตอน:
     *  1. สุ่มสร้าง AES key ขนาด 32 bytes และ IV ขนาด 16 bytes
     *  2. เข้ารหัส payload ด้วย AES-256-CBC → ciphertext (hex)
     *  3. นำ IV (hex) ไปต่อหน้า ciphertext → data2
     *  4. เข้ารหัส AES key ด้วย RSA PRIVATE key → data1 (base64)
     */
    encrypt(payload: string): CryptoResponse<{ data1: string; data2: string }> {
        try {
            // ขั้นตอนที่ 1: สุ่มสร้าง AES key และ IV
            const aesKey = crypto.randomBytes(AES_KEY_LENGTH);
            const iv = crypto.randomBytes(AES_IV_LENGTH);

            // ขั้นตอนที่ 2: เข้ารหัส payload ด้วย AES-256-CBC
            const cipher = crypto.createCipheriv(AES_ALGORITHM, aesKey, iv);
            let encrypted = cipher.update(payload, 'utf8', 'hex');
            encrypted += cipher.final('hex');

            // ขั้นตอนที่ 3: นำ IV (hex) ไปต่อหน้า ciphertext → data2
            // รูปแบบ: <32-char hex IV><ciphertext hex>
            const ivHex = iv.toString('hex');
            const data2 = ivHex + encrypted;

            // ขั้นตอนที่ 4: เข้ารหัส AES key ด้วย RSA PRIVATE key → data1
            const encryptedAesKey = crypto.privateEncrypt(
                {
                    key: this.privateKey,
                    padding: crypto.constants.RSA_PKCS1_PADDING,
                },
                aesKey,
            );
            const data1 = encryptedAesKey.toString('base64');

            this.logger.log('Payload encrypted successfully');

            return {
                successful: true,
                error_code: '',
                data: { data1, data2 },
            };
        } catch (error: unknown) {
            const message = error instanceof Error ? error.message : 'Unknown encryption error';
            this.logger.error(`Encryption failed: ${message}`);

            return {
                successful: false,
                error_code: `ENCRYPTION_FAILED: ${message}`,
                data: null,
            };
        }
    }

    /**
     * ถอดรหัสข้อมูลที่เข้ารหัสไว้โดย method `encrypt`
     *
     * ขั้นตอน:
     *  1. ถอดรหัส data1 (base64) ด้วย RSA PUBLIC key → AES key
     *  2. แยก IV (32 hex chars แรก) และ ciphertext จาก data2
     *  3. ถอดรหัส ciphertext ด้วย AES-256-CBC โดยใช้ key & IV ที่กู้คืนมา
     */
    decrypt(data1: string, data2: string): CryptoResponse<{ payload: string }> {
        try {
            // ขั้นตอนที่ 1: ถอดรหัส AES key โดยใช้ RSA PUBLIC key
            const encryptedAesKeyBuffer = Buffer.from(data1, 'base64');
            const aesKey = crypto.publicDecrypt(
                {
                    key: this.publicKey,
                    padding: crypto.constants.RSA_PKCS1_PADDING,
                },
                encryptedAesKeyBuffer,
            );

            // ขั้นตอนที่ 2: แยก IV และ ciphertext จาก data2
            // IV คือ 32 hex characters แรก (16 bytes)
            const ivHex = data2.substring(0, AES_IV_LENGTH * 2);
            const encryptedPayloadHex = data2.substring(AES_IV_LENGTH * 2);

            if (ivHex.length !== AES_IV_LENGTH * 2) {
                return {
                    successful: false,
                    error_code: 'DECRYPTION_FAILED: Invalid data2 format — IV too short',
                    data: null,
                };
            }

            const iv = Buffer.from(ivHex, 'hex');

            // ขั้นตอนที่ 3: ถอดรหัส payload ด้วย AES-256-CBC
            const decipher = crypto.createDecipheriv(AES_ALGORITHM, aesKey, iv);
            let decrypted = decipher.update(encryptedPayloadHex, 'hex', 'utf8');
            decrypted += decipher.final('utf8');

            this.logger.log('Payload decrypted successfully');

            return {
                successful: true,
                error_code: '',
                data: { payload: decrypted },
            };
        } catch (error: unknown) {
            const message = error instanceof Error ? error.message : 'Unknown decryption error';
            this.logger.error(`Decryption failed: ${message}`);

            return {
                successful: false,
                error_code: `DECRYPTION_FAILED: ${message}`,
                data: null,
            };
        }
    }
}
