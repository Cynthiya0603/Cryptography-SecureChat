package com.securechat;

import java.io.*;
import java.net.*;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class Server {
    private static final int PORT = 12345;
    private static final Map<String, ClientHandler> clientHandlers = new ConcurrentHashMap<>();
    private static final Map<String, String> clientPublicKeys = new ConcurrentHashMap<>();
    
    // Sequential ID counter
    private static int nextClientId = 0; 

    public static void main(String[] args) {
        System.out.println("Starting Secure Group Chat Server on port " + PORT + "...");
        ExecutorService pool = Executors.newCachedThreadPool();
        
        try (ServerSocket serverSocket = new ServerSocket(PORT)) {
            while (true) {
                Socket socket = serverSocket.accept();
                
                // Assign sequential ID
                String clientId = "User-" + nextClientId++; 
                
                ClientHandler handler = new ClientHandler(socket, clientId);
                pool.submit(handler);
                System.out.printf("New client connected: %s (Assigned ID: %s)\n", socket.getRemoteSocketAddress(), clientId);
            }
        } catch (IOException e) {
            System.err.println("Server error: " + e.getMessage());
        } finally {
            pool.shutdown();
        }
    }

    static void registerPublicKey(ClientHandler sender, String clientId, String publicKeyString) {
        clientPublicKeys.put(clientId, publicKeyString);
        clientHandlers.put(clientId, sender);
        System.out.printf("Public Key registered for Client ID: %s. Total clients: %d\n", clientId, clientHandlers.size());
        
        broadcastPublicKeys();
    }

    static void broadcastPublicKeys() {
        for (ClientHandler target : clientHandlers.values()) {
            for (Map.Entry<String, String> entry : clientPublicKeys.entrySet()) {
                String keyMessage = String.format("[KEY:%s:%s]", entry.getKey(), entry.getValue());
                target.send(keyMessage);
            }
        }
    }

    // Targeted Relay: Sends the encrypted AES key only to the intended recipient.
    static void sendAESKeyToRecipient(String fullMessage) {
        String content = fullMessage.substring(8, fullMessage.length() - 1);
        String recipientId = content.split(":", 3)[0];

        ClientHandler recipient = clientHandlers.get(recipientId);
        if (recipient != null) {
            recipient.send(fullMessage);
            System.out.println("Relayed AES key to: " + recipientId);
        } else {
            System.out.println("Error: Could not find recipient for AES key: " + recipientId);
        }
    }

    static void broadcastChatMessage(String message, ClientHandler sender) {
        for (ClientHandler c : clientHandlers.values()) {
            if (c != sender) {
                c.send(message);
            }
        }
    }

    static class ClientHandler implements Runnable {
        private final Socket socket;
        private BufferedReader in;
        private PrintWriter out;
        
        private final String clientId;

        ClientHandler(Socket s, String assignedId) {
            this.socket = s;
            this.clientId = assignedId; 
            try {
                in = new BufferedReader(new InputStreamReader(s.getInputStream()));
                out = new PrintWriter(s.getOutputStream(), true);
                
                // Send the assigned ID immediately upon connection
                out.println("[ID:" + clientId + "]"); 
                
            } catch (IOException e) {
                close();
            }
        }

        public void run() {
            try {
                String line;
                while ((line = in.readLine()) != null) {
                    if (line.startsWith("[PUBKEY:")) {
                        String content = line.substring(8, line.length() - 1);
                        String[] parts = content.split(":", 2);
                        if (parts.length == 2) {
                            registerPublicKey(this, parts[0], parts[1]);
                        }
                    } else if (line.startsWith("[AESKEY:")) {
                        sendAESKeyToRecipient(line); 
                    } else {
                        broadcastChatMessage(line, this);
                    }
                }
            } catch (IOException e) {
                // Client disconnected
            } finally {
                close();
            }
        }

        void send(String msg) {
            out.println(msg);
        }

        void close() {
            if (clientId != null) {
                clientHandlers.remove(clientId);
                clientPublicKeys.remove(clientId);
                System.out.println("Client disconnected: " + clientId);
            }

            try { 
                if (!socket.isClosed()) socket.close(); 
            } catch (IOException ignored) {}
        }
    }
}