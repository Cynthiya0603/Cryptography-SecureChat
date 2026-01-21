package com.securechat;

import javax.crypto.*;
import javax.crypto.spec.*;
import java.security.SecureRandom;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Base64;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class EncryptionUtil {
    private static final int IV_LENGTH = 12; 
    private static final int HMAC_LENGTH = 32; 

    public static String encryptAndAuthenticate(String plainText, SecretKey key) throws Exception {
        SecureRandom random = new SecureRandom();
        byte[] iv = new byte[IV_LENGTH];
        random.nextBytes(iv);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(128, iv);
        cipher.init(Cipher.ENCRYPT_MODE, key, spec);
        byte[] cipherText = cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8));

        Mac hmac = Mac.getInstance("HmacSHA256");
        hmac.init(key); 
        
        byte[] dataForHmac = new byte[iv.length + cipherText.length];
        System.arraycopy(iv, 0, dataForHmac, 0, iv.length);
        System.arraycopy(cipherText, 0, dataForHmac, iv.length, cipherText.length);
        
        byte[] hmacTag = hmac.doFinal(dataForHmac);

        byte[] combined = new byte[iv.length + HMAC_LENGTH + cipherText.length];
        System.arraycopy(iv, 0, combined, 0, iv.length);
        System.arraycopy(hmacTag, 0, combined, iv.length, HMAC_LENGTH);
        System.arraycopy(cipherText, 0, combined, iv.length + HMAC_LENGTH, cipherText.length);

        return Base64.getEncoder().encodeToString(combined);
    }

    public static String verifyAndDecrypt(String base64Message, SecretKey key) throws Exception {
        byte[] all = Base64.getDecoder().decode(base64Message);

        if (all.length < IV_LENGTH + HMAC_LENGTH) {
            throw new GeneralSecurityException("Invalid message length.");
        }

        byte[] iv = Arrays.copyOfRange(all, 0, IV_LENGTH);
        byte[] receivedHmac = Arrays.copyOfRange(all, IV_LENGTH, IV_LENGTH + HMAC_LENGTH);
        byte[] cipherText = Arrays.copyOfRange(all, IV_LENGTH + HMAC_LENGTH, all.length);

        Mac hmac = Mac.getInstance("HmacSHA256");
        hmac.init(key); 
        
        byte[] dataForHmac = new byte[iv.length + cipherText.length];
        System.arraycopy(iv, 0, dataForHmac, 0, iv.length);
        System.arraycopy(cipherText, 0, dataForHmac, iv.length, cipherText.length);
        
        byte[] calculatedHmac = hmac.doFinal(dataForHmac);

        if (!MessageDigest.isEqual(calculatedHmac, receivedHmac)) {
            throw new GeneralSecurityException("Message failed HMAC verification. Data may be altered.");
        }

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(128, iv);
        cipher.init(Cipher.DECRYPT_MODE, key, spec);

        byte[] plain = cipher.doFinal(cipherText);
        return new String(plain, StandardCharsets.UTF_8);
    }
}