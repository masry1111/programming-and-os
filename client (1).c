#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <openssl/evp.h>
#include "security.h"

#define PORT 8080
#define BUFFER_SIZE 1024

unsigned char *aes_key = (unsigned char *)"01234567890123456789012345678901";
unsigned char *aes_iv = (unsigned char *)"0123456789012345";

int main() {
    int sock;
    struct sockaddr_in server_address;
    char buffer[BUFFER_SIZE] = {0};

    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        perror("Socket failed");
        exit(EXIT_FAILURE);
    }

    server_address.sin_family = AF_INET;
    server_address.sin_port = htons(PORT);

    if (inet_pton(AF_INET, "127.0.0.1", &server_address.sin_addr) <= 0) {
        perror("Invalid address");
        close(sock);
        exit(EXIT_FAILURE);
    }

    if (connect(sock, (struct sockaddr*)&server_address, sizeof(server_address)) < 0) {
        perror("Connection failed");
        close(sock);
        exit(EXIT_FAILURE);
    }

    printf("Connected to server!\n");
    char input_user[50];
    char input_pass[50];
    char combined_credentials[100];

    printf("\n=== SECURE LOGIN ===\n");
    printf("Username: ");
    scanf("%49s", input_user);
    printf("Password: ");
    scanf("%49s", input_pass);
    
    int c;
    while ((c = getchar()) != '\n' && c != EOF);

    sprintf(combined_credentials, "%s %s", input_user, input_pass);

    send(sock, combined_credentials, strlen(combined_credentials) + 1, 0);
    printf("\nCredentials sent to server...\n");

    memset(buffer, 0, BUFFER_SIZE);
    read(sock, buffer, BUFFER_SIZE);

    if (strcmp(buffer, "AUTH_OK") == 0) {
        printf("Authentication approved by server\n\n");

        char message[BUFFER_SIZE];
        printf("Enter your custom message to send to the server: ");
        
        if (fgets(message, BUFFER_SIZE, stdin) != NULL) {
            message[strcspn(message, "\n")] = 0; 
            
            unsigned char ciphertext[BUFFER_SIZE];
            int ciphertext_len = aes_encrypt((unsigned char*)message, strlen(message), aes_key, aes_iv, ciphertext);
            
            send(sock, ciphertext, ciphertext_len, 0);
            printf("Encrypted message sent!\n");
            
            unsigned char server_response[BUFFER_SIZE];
            int response_bytes = read(sock, server_response, BUFFER_SIZE);
            
            if (response_bytes > 0) {
                unsigned char decrypted_response[BUFFER_SIZE];
                
                int decrypted_len = aes_decrypt(server_response, response_bytes, aes_key, aes_iv, decrypted_response);
                decrypted_response[decrypted_len] = '\0'; 
                
                printf("Decrypted response from server: %s\n", decrypted_response);
            }
        }
    } else {
        printf("Authentication rejected by server\n");
    }

    close(sock);
    return 0;
}
