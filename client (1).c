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
    getchar(); 

    sprintf(combined_credentials, "%s %s", input_user, input_pass);

    send(sock, combined_credentials, strlen(combined_credentials) + 1, 0);
    printf("\nCredentials sent to server...\n");

    memset(buffer, 0, BUFFER_SIZE);
    read(sock, buffer, BUFFER_SIZE);

    if (strcmp(buffer, "AUTH_OK") == 0) {
        printf("Authentication approved by server\n\n");

        while(1) {
            char command[BUFFER_SIZE];
            memset(command, 0, BUFFER_SIZE);
            
            printf("secure-shell> ");
            fgets(command, BUFFER_SIZE, stdin);
            command[strcspn(command, "\n")] = 0;

            if (strlen(command) == 0) continue;
            if (strcmp(command, "exit") == 0) break;

            char cmd[50] = {0};
            char filename[50] = {0};
            sscanf(command, "%49s %49s", cmd, filename);

            if (strcmp(cmd, "upload") == 0) {
                FILE *fp = fopen(filename, "r");
                if (!fp) {
                    printf("Error: Could not find '%s' on your local client.\n", filename);
                    continue;
                }
                char file_content[800] = {0};
                fread(file_content, 1, 799, fp);
                fclose(fp);
                sprintf(command, "upload %s %s", filename, file_content);
            }

            unsigned char ciphertext[BUFFER_SIZE];
            int ciphertext_len = aes_encrypt((unsigned char*)command, strlen(command), aes_key, aes_iv, ciphertext);
            
            send(sock, ciphertext, ciphertext_len, 0);
            
            unsigned char server_response[BUFFER_SIZE];
            memset(server_response, 0, BUFFER_SIZE);
            int response_bytes = read(sock, server_response, BUFFER_SIZE);
            
            if (response_bytes > 0) {
                unsigned char decrypted_response[BUFFER_SIZE];
                memset(decrypted_response, 0, BUFFER_SIZE);
                
                int decrypted_len = aes_decrypt(server_response, response_bytes, aes_key, aes_iv, decrypted_response);
                decrypted_response[decrypted_len] = '\0'; 
                
                if (strcmp(cmd, "download") == 0 && strncmp((char*)decrypted_response, "ERROR", 5) != 0 && strncmp((char*)decrypted_response, "DENIED", 6) != 0) {
                    FILE *fp = fopen(filename, "w");
                    if (fp) {
                        fprintf(fp, "%s", decrypted_response);
                        fclose(fp);
                        printf("SUCCESS: File '%s' downloaded and saved to your client.\n", filename);
                    } else {
                        printf("ERROR: Could not save file to client.\n");
                    }
                } else {
                    printf("Server: %s\n", decrypted_response);
                }
            }
        }
    } else {
        printf("Authentication rejected by server\n");
    }

    close(sock);
    return 0;
}


    close(sock);
    return 0;
}
