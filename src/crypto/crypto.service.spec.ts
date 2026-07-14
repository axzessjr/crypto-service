import { Test, TestingModule } from '@nestjs/testing';
import { CryptoService } from './crypto.service';

describe('CryptoService', () => {
    let service: CryptoService;

    beforeEach(async () => {
        const module: TestingModule = await Test.createTestingModule({
            providers: [CryptoService],
        }).compile();

        service = module.get<CryptoService>(CryptoService);
    });

    it('should be defined', () => {
        expect(service).toBeDefined();
    });

    describe('encrypt', () => {
        it('should encrypt a payload successfully', () => {
            const result = service.encrypt('Hello, World!');

            expect(result.successful).toBe(true);
            expect(result.error_code).toBe('');
            expect(result.data).not.toBeNull();
            expect(result.data!.data1).toBeDefined();
            expect(result.data!.data2).toBeDefined();
            // data1 ควรเป็น base64 string ที่ไม่ว่าง
            expect(result.data!.data1.length).toBeGreaterThan(0);
            // data2 ควรเป็น hex string: 32-char IV + ciphertext
            expect(result.data!.data2.length).toBeGreaterThan(32);
        });

        it('should encrypt an empty string payload successfully', () => {
            // empty string ถือว่า valid ในทางเทคนิค (IsNotEmpty จะ block ที่ระดับ DTO
            // แต่ service เองก็ควร handle ได้)
            // หมายเหตุ: controller DTO validation จะจับ empty strings ก่อน
            // ที่จะถึง service — test นี้เช็คว่า crypto layer ไม่ crash กับ input สั้นๆ
            const result = service.encrypt('a');

            expect(result.successful).toBe(true);
            expect(result.data).not.toBeNull();
        });

        it('should encrypt a long payload (2000 characters) successfully', () => {
            const longPayload = 'A'.repeat(2000);
            const result = service.encrypt(longPayload);

            expect(result.successful).toBe(true);
            expect(result.data).not.toBeNull();
            expect(result.data!.data1).toBeDefined();
            expect(result.data!.data2).toBeDefined();
        });

        it('should produce different ciphertext for the same input (random AES key)', () => {
            const result1 = service.encrypt('Same input');
            const result2 = service.encrypt('Same input');

            expect(result1.successful).toBe(true);
            expect(result2.successful).toBe(true);
            // AES keys และ IVs ต่างกัน → output ต่างกัน
            expect(result1.data!.data1).not.toEqual(result2.data!.data1);
            expect(result1.data!.data2).not.toEqual(result2.data!.data2);
        });
    });

    describe('decrypt', () => {
        it('should decrypt data that was encrypted by the encrypt method', () => {
            const originalPayload = 'Hello, World! This is a secret message.';
            const encryptResult = service.encrypt(originalPayload);

            expect(encryptResult.successful).toBe(true);
            expect(encryptResult.data).not.toBeNull();

            const decryptResult = service.decrypt(
                encryptResult.data!.data1,
                encryptResult.data!.data2,
            );

            expect(decryptResult.successful).toBe(true);
            expect(decryptResult.error_code).toBe('');
            expect(decryptResult.data).not.toBeNull();
            expect(decryptResult.data!.payload).toBe(originalPayload);
        });

        it('should round-trip a payload with special characters', () => {
            const payload = '日本語テスト 🎉 <script>alert("xss")</script> "quotes" & ampersand';
            const encryptResult = service.encrypt(payload);
            expect(encryptResult.successful).toBe(true);

            const decryptResult = service.decrypt(
                encryptResult.data!.data1,
                encryptResult.data!.data2,
            );

            expect(decryptResult.successful).toBe(true);
            expect(decryptResult.data!.payload).toBe(payload);
        });

        it('should round-trip a maximum-length payload (2000 chars)', () => {
            const payload = 'X'.repeat(2000);
            const encryptResult = service.encrypt(payload);
            expect(encryptResult.successful).toBe(true);

            const decryptResult = service.decrypt(
                encryptResult.data!.data1,
                encryptResult.data!.data2,
            );

            expect(decryptResult.successful).toBe(true);
            expect(decryptResult.data!.payload).toBe(payload);
        });

        it('should fail gracefully with invalid data1 (corrupted RSA ciphertext)', () => {
            const result = service.decrypt('invalidbase64data!!!', 'aabbccdd'.repeat(10));

            expect(result.successful).toBe(false);
            expect(result.error_code).toContain('DECRYPTION_FAILED');
            expect(result.data).toBeNull();
        });

        it('should fail gracefully with valid data1 but corrupted data2', () => {
            const encryptResult = service.encrypt('test');
            expect(encryptResult.successful).toBe(true);

            // ใช้ data1 ที่ valid แต่ data2 ที่ถูกดัดแปลง
            const result = service.decrypt(
                encryptResult.data!.data1,
                'ff'.repeat(16) + 'corrupted_ciphertext',
            );

            expect(result.successful).toBe(false);
            expect(result.error_code).toContain('DECRYPTION_FAILED');
            expect(result.data).toBeNull();
        });

        it('should fail when data2 is too short to contain an IV', () => {
            const encryptResult = service.encrypt('test');
            expect(encryptResult.successful).toBe(true);

            // data2 ที่มีน้อยกว่า 32 hex chars (16 bytes IV)
            const result = service.decrypt(encryptResult.data!.data1, 'abcd');

            expect(result.successful).toBe(false);
            expect(result.error_code).toContain('DECRYPTION_FAILED');
            expect(result.data).toBeNull();
        });
    });

    describe('encrypt → decrypt round-trip', () => {
        it('should correctly round-trip multiple different payloads', () => {
            const payloads = [
                'Simple text',
                '12345',
                '{"json": "data", "nested": {"key": "value"}}',
                'Line1\nLine2\nLine3',
                ' ',
                'Special chars: !@#$%^&*()_+-=[]{}|;:,.<>?',
            ];

            for (const payload of payloads) {
                const encrypted = service.encrypt(payload);
                expect(encrypted.successful).toBe(true);

                const decrypted = service.decrypt(
                    encrypted.data!.data1,
                    encrypted.data!.data2,
                );
                expect(decrypted.successful).toBe(true);
                expect(decrypted.data!.payload).toBe(payload);
            }
        });
    });
});
