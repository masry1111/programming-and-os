#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <openssl/evp.h>
#include "security.h"

#define PORT 8080
#define BUFFER_SIZE 1024

unsigned char *aes_key = (unsigned char *)"01234567890123456789012345678901";
unsigned char *aes_iv = (unsigned char *)"0123456789012345";

int authenticate_user(const char *client_credentials, char *user_level) {
    FILE *file = fopen("users.txt", "r");
    if (file == NULL) {
        perror("Could not open users.txt");
        return 0; 
    }

    char file_user[50], file_pass[50], file_level[20];
    char client_user[50], client_pass[50];

    if (sscanf(client_credentials, "%49s %49s", client_user, client_pass) != 2) {
        fclose(file);
        return 0;
    }

    char line[256];

    while (fgets(line, sizeof(line), file)) {
        if (sscanf(line, "%49s %49s %19s", file_user, file_pass, file_level) == 3) {
            if (strcmp(client_user, file_user) == 0 && strcmp(client_pass, file_pass) == 0) {
                strcpy(user_level, file_level);
                fclose(file);
                return 1;
            }
        }
   }

    fclose(file);
    return 0; 
}

void *client_handler(void *socket_desc) {
    int sock = *(int*)socket_desc;
    free(socket_desc); 

    char key_buffer[BUFFER_SIZE] = {0};
    char message_buffer[BUFFER_SIZE] = {0};
    char access_level[20] = {0};
    int bytes_read;

    read(sock, key_buffer, BUFFER_SIZE);

    if (authenticate_user(key_buffer, access_level)) {
        printf("[Socket %d] Authentication successful! Level: %s\n", sock, access_level);
        send(sock, "AUTH_OK", strlen("AUTH_OK") + 1, 0);

        while ((bytes_read = read(sock, message_buffer, BUFFER_SIZE)) > 0) {
            
            printf("[Socket %d] Encrypted message received (Hex): ", sock);
            for(int i = 0; i < bytes_read; i++) {
                printf("%02x", (unsigned char)message_buffer[i]);
            }
            printf("\n");

            unsigned char decrypted_message[BUFFER_SIZE];
            int decrypted_len = aes_decrypt((unsigned char*)message_buffer, bytes_read, aes_key, aes_iv, decrypted_message);
            decrypted_message[decrypted_len] = '\0'; 

            printf("[Socket %d] Decrypted command: %s\n", sock, decrypted_message);

            char server_reply[BUFFER_SIZE];
            memset(server_reply, 0, BUFFER_SIZE);
            
            char cmd[50] = {0};
            char arg1[50] = {0};
            char arg2[800] = {0};
            
            sscanf((char*)decrypted_message, "%49s %49s %[^\n]", cmd, arg1, arg2);

            if (strcmp(cmd, "ls") == 0) {
                FILE *fp = popen("ls", "r");
                if (fp) {
                    fread(server_reply, 1, BUFFER_SIZE - 1, fp);
                    pclose(fp);
                } else {
                    sprintf(server_reply, "ERROR: Could not execute ls.");
                }
            } 
            else if (strcmp(cmd, "cat") == 0 || strcmp(cmd, "read") == 0) {
                FILE *fp = fopen(arg1, "r");
                if (fp) {
                    fread(server_reply, 1, BUFFER_SIZE - 1, fp);
                    fclose(fp);
                } else {
                    sprintf(server_reply, "ERROR: Could not read file '%s'.", arg1);
                }
            } 
            else if (strcmp(cmd, "cp") == 0 || strcmp(cmd, "copy") == 0) {
                if (strcmp(access_level, "TopLevel") == 0 || strcmp(access_level, "MediumLevel") == 0) {
                    char sys_cmd[900];
                    snprintf(sys_cmd, sizeof(sys_cmd), "cp %s %s", arg1, arg2);
                    if (system(sys_cmd) == 0) {
                        sprintf(server_reply, "SUCCESS: File copied from '%s' to '%s'.", arg1, arg2);
                    } else {
                        sprintf(server_reply, "ERROR: Could not copy file.");
                    }
                } else {
                    sprintf(server_reply, "DENIED: Medium or TopLevel access required.");
                }
            } 
            else if (strcmp(cmd, "edit") == 0) {
                if (strcmp(access_level, "TopLevel") == 0 || strcmp(access_level, "MediumLevel") == 0) {
                    FILE *fp = fopen(arg1, "a");
                    if (fp) {
                        fprintf(fp, "%s\n", arg2);
                        fclose(fp);
                        sprintf(server_reply, "SUCCESS: File '%s' edited.", arg1);
                    } else {
                        sprintf(server_reply, "ERROR: Could not open '%s' for editing.", arg1);
                    }
                } else {
                    sprintf(server_reply, "DENIED: Medium or TopLevel access required.");
                }
            } 
            else if (strcmp(cmd, "rm") == 0 || strcmp(cmd, "delete") == 0) {
                if (strcmp(access_level, "TopLevel") == 0) {
                    if (remove(arg1) == 0) {
                        sprintf(server_reply, "SUCCESS: File '%s' deleted.", arg1);
                    } else {
                        sprintf(server_reply, "ERROR: Could not delete '%s'.", arg1);
                    }
                } else {
                    sprintf(server_reply, "DENIED: TopLevel access required.");
                }
            } 
            else if (strcmp(cmd, "upload") == 0) {
                if (strcmp(access_level, "TopLevel") == 0) {
                    FILE *fp = fopen(arg1, "w");
                    if (fp) {
                        fprintf(fp, "%s", arg2);
                        fclose(fp);
                        sprintf(server_reply, "SUCCESS: File '%s' uploaded.", arg1);
                    } else {
                        sprintf(server_reply, "ERROR: Could not create file '%s'.", arg1);
                    }
                } else {
                    sprintf(server_reply, "DENIED: TopLevel access required.");
                }
            } 
            else if (strcmp(cmd, "download") == 0) {
                if (strcmp(access_level, "TopLevel") == 0) {
                    FILE *fp = fopen(arg1, "r");
                    if (fp) {
                        fread(server_reply, 1, BUFFER_SIZE - 1, fp);
                        fclose(fp);
                    } else {
                        sprintf(server_reply, "ERROR: Could not download '%s'.", arg1);
                    }
                } else {
                    sprintf(server_reply, "DENIED: TopLevel access required.");
                }
            }
            else if (strcmp(cmd, "touch") == 0) {
                if (strcmp(access_level, "TopLevel") == 0 || strcmp(access_level, "MediumLevel") == 0) {
                    FILE *fp = fopen(arg1, "w");
                    if (fp) {
                        fclose(fp); 
                        sprintf(server_reply, "SUCCESS: Empty file '%s' created.", arg1);
                    } else {
                        sprintf(server_reply, "ERROR: Could not create '%s'.", arg1);
                    }
                } else {
                    sprintf(server_reply, "DENIED: Medium or TopLevel access required.");
                }
            }
            else {
                sprintf(server_reply, "ERROR: Command not recognized.");
            }

            unsigned char reply_ciphertext[BUFFER_SIZE];
            int reply_ciphertext_len = aes_encrypt((unsigned char*)server_reply, strlen(server_reply), aes_key, aes_iv, reply_ciphertext);

            send(sock, reply_ciphertext, reply_ciphertext_len, 0);
            memset(message_buffer, 0, BUFFER_SIZE);
        }
    } else {
        printf("[Socket %d] Authentication failed!\n", sock);
        send(sock, "AUTH_FAIL", strlen("AUTH_FAIL") + 1, 0);
    }

    printf("[Socket %d] Client disconnected.\n", sock);
    close(sock);
    return NULL;
}

int main() {
    int server_fd;
    struct sockaddr_in address;

    server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        perror("Socket failed");
        exit(EXIT_FAILURE);
    }

    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(PORT);

    if (bind(server_fd, (struct sockaddr*)&address, sizeof(address)) < 0) {
        perror("Bind failed");
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    if (listen(server_fd, 3) < 0) {
        perror("Listen failed");
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    printf("Server listening on port %d...\n", PORT);

    while(1) {
        struct sockaddr_in client_address;
        int addrlen = sizeof(client_address);
        
        int new_socket = accept(server_fd, (struct sockaddr*)&client_address, (socklen_t*)&addrlen);
        if (new_socket < 0) {
            perror("Accept failed");
            continue;
        }

        printf("New client connected on socket %d!\n", new_socket);

        int *new_sock_ptr = malloc(sizeof(int));
        *new_sock_ptr = new_socket;

        pthread_t thread_id;
        if (pthread_create(&thread_id, NULL, client_handler, (void*)new_sock_ptr) < 0) {
            perror("Could not create thread");
            free(new_sock_ptr);
            close(new_socket);
            continue;
        }

        pthread_detach(thread_id); 
    }

    close(server_fd);
    return 0;
}
