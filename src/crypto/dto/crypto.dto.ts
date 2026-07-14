import { IsNotEmpty, IsString, MaxLength } from 'class-validator';
import { ApiProperty } from '@nestjs/swagger';

/**
 * DTO สำหรับ POST /get-encrypt-data endpoint
 * รับ plaintext payload ที่ต้องการเข้ารหัส
 */
export class EncryptRequestDto {
    @ApiProperty({
        description: 'The plaintext payload to encrypt',
        example: 'Hello, World!',
        maxLength: 2000,
    })
    @IsString()
    @IsNotEmpty({ message: 'payload must not be empty' })
    @MaxLength(2000, { message: 'payload must not exceed 2000 characters' })
    payload: string;
}

/**
 * DTO สำหรับ POST /get-decrypt-data endpoint
 * รับ data1 (AES key ที่เข้ารหัสด้วย RSA) และ data2 (payload ที่เข้ารหัสด้วย AES พร้อม IV)
 */
export class DecryptRequestDto {
    @ApiProperty({
        description: 'The RSA-encrypted AES key (base64 encoded)',
        example: 'base64-encoded-encrypted-aes-key',
    })
    @IsString()
    @IsNotEmpty({ message: 'data1 must not be empty' })
    data1: string;

    @ApiProperty({
        description: 'The AES-encrypted payload with prepended IV (hex encoded)',
        example: 'hex-encoded-iv-and-ciphertext',
    })
    @IsString()
    @IsNotEmpty({ message: 'data2 must not be empty' })
    data2: string;
}

/**
 * Swagger schema สำหรับ response data ของการเข้ารหัส
 */
export class EncryptResponseData {
    @ApiProperty({ description: 'RSA-encrypted AES key (base64)', example: 'base64string...' })
    data1: string;

    @ApiProperty({ description: 'IV + AES-encrypted payload (hex)', example: 'hexstring...' })
    data2: string;
}

/**
 * Swagger schema สำหรับ response data ของการถอดรหัส
 */
export class DecryptResponseData {
    @ApiProperty({ description: 'The decrypted plaintext payload', example: 'Hello, World!' })
    payload: string;
}

/**
 * Response wrapper มาตรฐานสำหรับ encrypt endpoint
 */
export class EncryptResponseDto {
    @ApiProperty({ description: 'Whether the operation succeeded', example: true })
    successful: boolean;

    @ApiProperty({ description: 'Error code if the operation failed', example: '' })
    error_code: string;

    @ApiProperty({
        description: 'The encrypted data, or null on failure',
        type: EncryptResponseData,
        nullable: true,
    })
    data: EncryptResponseData | null;
}

/**
 * Response wrapper มาตรฐานสำหรับ decrypt endpoint
 */
export class DecryptResponseDto {
    @ApiProperty({ description: 'Whether the operation succeeded', example: true })
    successful: boolean;

    @ApiProperty({ description: 'Error code if the operation failed', example: '' })
    error_code: string;

    @ApiProperty({
        description: 'The decrypted data, or null on failure',
        type: DecryptResponseData,
        nullable: true,
    })
    data: DecryptResponseData | null;
}
