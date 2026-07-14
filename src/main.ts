import { NestFactory } from '@nestjs/core';
import { ValidationPipe } from '@nestjs/common';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import { AppModule } from './app.module';

async function bootstrap() {
    const app = await NestFactory.create(AppModule);

    // เปิดใช้งาน global validation ด้วย class-validator & class-transformer
    app.useGlobalPipes(
        new ValidationPipe({
            whitelist: true,
            forbidNonWhitelisted: true,
            transform: true,
        }),
    );

    // ตั้งค่า Swagger documentation ที่ path /api-docs
    const swaggerConfig = new DocumentBuilder()
        .setTitle('Crypto Service')
        .setDescription(
            'A hybrid RSA + AES cryptography service. ' +
            'Encrypts payloads with AES-256-CBC and protects the AES key with RSA. ' +
            'Uses crypto.privateEncrypt / crypto.publicDecrypt per specification.',
        )
        .setVersion('1.0.0')
        .build();

    const document = SwaggerModule.createDocument(app, swaggerConfig);
    SwaggerModule.setup('api-docs', app, document);

    const port = process.env.PORT ?? 3000;
    await app.listen(port);
    console.log(`🚀 Crypto Service is running on: http://localhost:${port}`);
    console.log(`📚 Swagger docs available at:     http://localhost:${port}/api-docs`);
}

bootstrap();
