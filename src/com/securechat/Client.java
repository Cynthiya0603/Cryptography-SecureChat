package com.securechat;

import java.io.*;
import java.net.Socket;
import java.security.*;
import javax.crypto.*;
import javax.crypto.spec.SecretKeySpec;
import java.util.concurrent.ConcurrentHashMap;
import java.util.Map;
import java.util.Random;

public class Client {
    private static final String SERVER = "localhost";
    private static final int PORT = 12345;
    
    // Set by the server upon connection
    private static String CLIENT_ID = null; 

    private static KeyPair myKeyPair;
    private static SecretKey aesSessionKey;
    private static final Map<String, PublicKey> knownPublicKeys = new ConcurrentHashMap<>();
    
    private static String keyInitiatorId = null; 
    
    // Persistent output stream for stable communication
    private static PrintWriter clientOut; 
    

    public static void main(String[] args) {
        try {
            myKeyPair = KeyExchangeUtil.generateKeyPair();
            String myPublicKeyString = KeyExchangeUtil.publicKeyToString(myKeyPair.getPublic());

            try (Socket socket = new Socket(SERVER, PORT);
                 BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream()))) { 

                clientOut = new PrintWriter(socket.getOutputStream(), true);

                System.out.println("✅ Connected to Secure Chat Server");
                
                // 1. Wait for ID from server
                String idMessage = in.readLine();
                if (idMessage == null || !idMessage.startsWith("[ID:")) {
                    throw new IOException("Failed to receive client ID from server.");
                }
                CLIENT_ID = idMessage.substring(4, idMessage.length() - 1);
                
                System.out.println("   (My ID is " + CLIENT_ID + ")");
                
                // Use persistent stream for initial public key send
                clientOut.println("[PUBKEY:" + CLIENT_ID + ":" + myPublicKeyString + "]");
                System.out.println("   (Sent ID and Public Key to Server)");

                // Receiver Thread: Handles all incoming server messages
                new Thread(() -> {
                    String msg;
                    try {
                        while ((msg = in.readLine()) != null) {
                            if (msg.startsWith("[ID:")) {
                                // Ignore redundant ID messages if any
                            } else if (msg.startsWith("[KEY:")) {
                                handleIncomingPublicKey(msg);
                            } else if (msg.startsWith("[AESKEY:")) {
                                handleIncomingAESKey(msg);
                            } else {
                                handleIncomingChatMessage(msg);
                            }
                        }
                    } catch (IOException e) {
                        System.out.println("\n[INFO] Connection closed.");
                    } catch (Exception e) {
                        System.out.println("\n[ERROR] Receiver thread failed: " + e.getMessage());
                    }
                }).start();

                // Main Thread: Waits for key exchange to complete
                // FIX: No more periodic check in the main loop to avoid race conditions.
                while (aesSessionKey == null) {
                    System.out.println("   Waiting for AES key exchange...");
                    
                    Thread.sleep(2000); 
                }
                
                System.out.println("🔑 Key exchange complete. Start chatting (type 'exit' to quit):");

                BufferedReader console = new BufferedReader(new InputStreamReader(System.in));
                String text;
                System.out.print("> ");
                
                // Use persistent stream for chat messages
                while ((text = console.readLine()) != null) {
                    if ("exit".equalsIgnoreCase(text)) break;
                    
                    String encryptedPayload = encryptChat(CLIENT_ID + ":" + text);
                    clientOut.println(encryptedPayload); 
                    System.out.print("> ");
                }

            }

        } catch (Exception e) {
            System.err.println("Client error: Could not connect or failed setup.");
            e.printStackTrace();
        }
        System.out.println("[INFO] Chat session ended.");
    }
    
    // FIX: This method is now the sole trigger for initiation when aesSessionKey == null
    private static void handleIncomingPublicKey(String msg) throws Exception {
        String content = msg.substring(5, msg.length() - 1); 
        String[] parts = content.split(":", 2);
        String receivedId = parts[0];
        String keyString = parts[1];

        if (receivedId.equals(CLIENT_ID)) return;

        PublicKey newKey = KeyExchangeUtil.stringToPublicKey(keyString);
        
        if (!knownPublicKeys.containsKey(receivedId)) {
            knownPublicKeys.put(receivedId, newKey);
            System.out.println("\n   (Received Public Key from " + receivedId + ")");
            
            // 1. If AES key is NOT set, check if we should initiate it
            if (aesSessionKey == null) { 
                checkAndInitiateKeyExchange();
            } else if (CLIENT_ID.equals(keyInitiatorId)) {
                // 2. If AES key IS set AND we are the initiator, send key to the new client
                System.out.println("   (New client joined! Sending existing AES key to " + receivedId + "...)");
                sendExistingAESKeyToNewRecipient(receivedId, newKey);
            }
        }
    }
    
    private static void checkAndInitiateKeyExchange() throws Exception {
        if (aesSessionKey != null || keyInitiatorId != null) {
            return;
        }

        if (knownPublicKeys.isEmpty()) {
            return;
        }

        String smallestId = CLIENT_ID;
        for (String id : knownPublicKeys.keySet()) {
            if (id.compareTo(smallestId) < 0) {
                smallestId = id;
            }
        }

        // The client with the lowest sequential ID initiates.
        if (CLIENT_ID.equals(smallestId)) {
            keyInitiatorId = CLIENT_ID;
            initiateGroupAESKeyExchange();
        }
    }
    
    private static void initiateGroupAESKeyExchange() throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256); 
        SecretKey generatedKey = keyGen.generateKey();
        aesSessionKey = new SecretKeySpec(generatedKey.getEncoded(), "AES");
        
        System.out.println("\n--- Initiating group key exchange ---");

        for (Map.Entry<String, PublicKey> entry : knownPublicKeys.entrySet()) {
            String recipientId = entry.getKey();
            PublicKey recipientKey = entry.getValue();

            sendKeyToRecipient(recipientId, recipientKey);
        }
        
        // Final stabilized delay time
        System.out.println("   (Waiting 5 seconds for recipients to finish key setup...)"); 
        Thread.sleep(5000); 
    }

    private static void sendExistingAESKeyToNewRecipient(String recipientId, PublicKey recipientKey) throws Exception {
        // This is only called when aesSessionKey is already set.
        sendKeyToRecipient(recipientId, recipientKey);
    }

    private static void sendKeyToRecipient(String recipientId, PublicKey recipientKey) throws Exception {
        String encryptedAesKey = KeyExchangeUtil.encryptWithPublicKey(
            aesSessionKey.getEncoded(), 
            recipientKey
        );
        
        String messageToSend = String.format("[AESKEY:%s:%s:%s]", 
                                              recipientId, 
                                              CLIENT_ID, 
                                              encryptedAesKey);

        if (clientOut != null) {
            clientOut.println(messageToSend);
        } else {
            System.err.println("Fatal Error: Cannot send key, persistent stream is null.");
        }
    }
    

    private static void handleIncomingAESKey(String msg) throws Exception {
        if (aesSessionKey != null) return;
        
        String content = msg.substring(8, msg.length() - 1); 
        String[] parts = content.split(":", 3);
        String recipientId = parts[0];

        if (!recipientId.equals(CLIENT_ID)) return;

        String encryptedAesKey = parts[2];

        byte[] decryptedAesBytes = KeyExchangeUtil.decryptWithPrivateKey(
            encryptedAesKey, 
            myKeyPair.getPrivate()
        );
        
        aesSessionKey = new SecretKeySpec(decryptedAesBytes, "AES"); 
        keyInitiatorId = parts[1]; 
        System.out.println("\n🔑 (Successfully received and decrypted AES Session Key)");
    }

    private static void handleIncomingChatMessage(String msg) {
        try {
            if (aesSessionKey == null) {
                System.out.println("\n[WARNING] Received message before AES Key was ready. Ignoring.");
                return;
            }
            
            String decrypted = EncryptionUtil.verifyAndDecrypt(msg, aesSessionKey);
            
            String[] parts = decrypted.split(":", 2);
            String senderId = parts[0];
            String messageContent = parts[1];

            System.out.println("\n" + senderId + ": " + messageContent);
            System.out.print("> "); 
        } catch (GeneralSecurityException e) {
            System.out.println("\n[SECURITY ALERT] Received a corrupted or forged message! Verification failed.");
            System.out.print("> ");
        } catch (Exception e) {
            System.out.println("\n[ERROR] Could not process incoming message.");
            // Temporarily print the stack trace for final debugging if needed
            e.printStackTrace(); 
            System.out.print("> ");
        }
    }

    private static String encryptChat(String plainText) throws Exception {
        return EncryptionUtil.encryptAndAuthenticate(plainText, aesSessionKey);
    }
}