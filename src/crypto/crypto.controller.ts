import { Controller, Post, Body, HttpCode } from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse, ApiBody } from '@nestjs/swagger';
import { CryptoService } from './crypto.service';
import {
    EncryptRequestDto,
    DecryptRequestDto,
    EncryptResponseDto,
    DecryptResponseDto,
} from './dto/crypto.dto';

@ApiTags('Cryptography')
@Controller()
export class CryptoController {
    constructor(private readonly cryptoService: CryptoService) {}

    /**
     * เข้ารหัส plaintext payload โดยใช้ hybrid RSA + AES encryption
     */
    @Post('get-encrypt-data')
    @HttpCode(200)
    @ApiOperation({
        summary: 'Encrypt a payload',
        description:
            'Encrypts the provided plaintext payload using a randomly generated AES-256-CBC key. ' +
            'The AES key is then encrypted with an RSA private key. ' +
            'Returns data1 (encrypted AES key) and data2 (IV + encrypted payload).',
    })
    @ApiBody({ type: EncryptRequestDto })
    @ApiResponse({
        status: 200,
        description: 'Encryption result',
        type: EncryptResponseDto,
    })
    @ApiResponse({
        status: 400,
        description: 'Validation error (e.g. payload too long or missing)',
    })
    encrypt(@Body() dto: EncryptRequestDto): EncryptResponseDto {
        return this.cryptoService.encrypt(dto.payload);
    }

    /**
     * ถอดรหัสข้อมูลที่เข้ารหัสไว้โดย encrypt endpoint
     */
    @Post('get-decrypt-data')
    @HttpCode(200)
    @ApiOperation({
        summary: 'Decrypt encrypted data',
        description:
            'Decrypts the provided data1 (RSA-encrypted AES key) and data2 (IV + AES-encrypted payload) ' +
            'to recover the original plaintext payload.',
    })
    @ApiBody({ type: DecryptRequestDto })
    @ApiResponse({
        status: 200,
        description: 'Decryption result',
        type: DecryptResponseDto,
    })
    @ApiResponse({
        status: 400,
        description: 'Validation error (e.g. data1 or data2 missing)',
    })
    decrypt(@Body() dto: DecryptRequestDto): DecryptResponseDto {
        return this.cryptoService.decrypt(dto.data1, dto.data2);
    }
}
