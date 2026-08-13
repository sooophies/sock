/*
 * Copyright (C) 2026 Sophie Sitzler
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

// @file sock.h

#ifndef _SO_SOCK_H
#define _SO_SOCK_H

#include <stdbool.h>
#include <sys/socket.h>

// @include <openssl/ssl.h>
#include <openssl/ssl.h>

// @enum sock_err_t
typedef enum {
  SOCK_ERR_OK                  =  0,
  SOCK_ERR_NO_SOCKET           =  1,
  SOCK_ERR_UNKNOWN_HOST        =  2,
  SOCK_ERR_NO_ADDR_REUSE       =  3,
  SOCK_ERR_ADDR_IN_USE         =  4,
  SOCK_ERR_NO_LISTEN           =  5,
  SOCK_ERR_NO_SSL_CONTEXT      =  6,
  SOCK_ERR_INVALID_CERTIFICATE =  7,
  SOCK_ERR_INVALID_PRIVATE_KEY =  8,
  SOCK_ERR_READ_TIMEOUT        =  9,
  SOCK_ERR_REQUEST_TOO_LONG    = 10,
  SOCK_ERR__COUNT
} sock_err_t;

// @type sock_t
// @groupdef sock_t
typedef struct sock sock_t;

// @struct sock_host_t
typedef struct {
  char *hostname;
  char *certificate;
  char *private_key;
  SSL_CTX *ssl_ctx;
} sock_host_t;

// @struct sock_bind_t
typedef struct {
  int sockfd;
  sock_host_t *hosts;
  int hosts_len;
  int port;
} sock_bind_t;

// @struct sock_conn_t
// @groupdef sock_conn_t
typedef struct {
  int sockfd;
  struct sockaddr addr;
  int addr_len;
  SSL *ssl;
  sock_bind_t *curr_bind;
  sock_host_t *curr_host;
  sock_t *sock;
} sock_conn_t;

// @type sock_global_fn_t
typedef sock_err_t (*sock_global_fn_t)(sock_t *, sock_conn_t *);

// @struct sock
// @group sock_t
struct sock {
  sock_bind_t *binds;
  size_t binds_len;
  pthread_t thread;
  bool quit;
  SSL_CTX *ssl_ctx;
  sock_global_fn_t fn;
  void *ext;
};

// @func sock_init
// @group sock_t
sock_t *sock_init(void);

// @func sock_cleanup
// @group sock_t
void sock_cleanup(sock_t *self);

// @func sock_set_ext
// @group sock_t
void sock_set_ext(sock_t *self, void *ext);

// @func sock_on_global
// @group sock-t
void sock_on_global(sock_t *self, sock_global_fn_t fn);

// @func sock_bind
// @group sock_t
sock_err_t sock_bind(sock_t *self, char *hostname, int port, sock_host_t *hosts, int hosts_len);

// @func sock_listen
// @group sock_t
sock_err_t sock_listen(sock_t *self);

// @func sock_bind_listen
// @group sock_t
sock_err_t sock_bind_listen(sock_t *self, char *hostname, int port);

// @func sock_close
// @group sock_t
void sock_close(sock_t *self);

// @func sock_conn_read
// @group sock_conn_t
ssize_t sock_conn_read(sock_conn_t *conn, char *buffer, size_t len);

// @func sock_conn_write
// @group sock_conn_t
ssize_t sock_conn_write(sock_conn_t *conn, char *buffer, size_t len);

#ifdef SO_SOCK_IMPL

#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <netdb.h>
#include <poll.h>
#include <errno.h>
#include <signal.h>

// @macro SOCK_SERVER_BACKLOG
// @internal
#define SOCK_SERVER_BACKLOG 5

// @macro SOCK_SERVER_SLEEP_TIME
// @internal
#define SOCK_SERVER_SLEEP_TIME 100000000

// @macro SOCK_SERVER_POLL_TIME
// @internal
#define SOCK_SERVER_POLL_TIME 100

// @impl sock_init
sock_t *sock_init(void) {
  sock_t *self= (sock_t *) malloc(sizeof(sock_t));
  *self = (sock_t) {
    .binds = NULL,
    .binds_len = 0,
    .quit = false,
    .ssl_ctx = NULL,
    .fn = NULL,
    .ext = NULL,
  };
  return self;
}

// @impl sock_cleanup
void sock_cleanup(sock_t *self) {
  if (self->binds != NULL) {
    for (size_t i = 0; i < self->binds_len; i++) {
      for (size_t j = 0; j < self->binds[i].hosts_len; j++) {
        if (self->binds[i].hosts[j].ssl_ctx != NULL) {
          SSL_CTX_free(self->binds[i].hosts[j].ssl_ctx);
        }
      }
    }
    free(self->binds);
  }
  if (self->ssl_ctx != NULL) {
    SSL_CTX_free(self->ssl_ctx);
  }
  free(self);
}

// @impl sock_set_ext
void sock_set_ext(sock_t *self, void *ext) {
  self->ext = ext;
}

// @impl sock_on_global
void sock_on_global(sock_t *self, sock_global_fn_t fn) {
  self->fn = fn;
}

// @impl sock_conn_read
ssize_t sock_conn_read(sock_conn_t *conn, char *buffer, size_t len) {
  if (conn->ssl != NULL) {
    return SSL_read(conn->ssl, buffer, len);
  }
  return read(conn->sockfd, buffer, len);
}

// @impl sock_conn_write
ssize_t sock_conn_write(sock_conn_t *conn, char *buffer, size_t len) {
  if (conn->ssl != NULL) {
    return SSL_write(conn->ssl, buffer, len);
  }
  return write(conn->sockfd, buffer, len);
}

// @func _sock_client_handle
// @internal
void *_sock_client_handle(void *ptr) {
  if (!ptr) {
    pthread_exit(0);
  }
  sock_conn_t *conn = (sock_conn_t *) ptr;
  struct timeval timeout;
  timeout.tv_sec = 5;
  timeout.tv_usec = 0;
  if (setsockopt(conn->sockfd, SOL_SOCKET, SO_RCVTIMEO, (char *) &timeout, sizeof(timeout)) < 0) {
    close(conn->sockfd);
    free(conn);
    pthread_exit(0);
  }
  if (conn->curr_bind->hosts_len > 0) {
    SSL_CTX_set_tlsext_servername_arg(conn->sock->ssl_ctx, (void *) conn);
    conn->ssl = SSL_new(conn->sock->ssl_ctx);
    if (
      conn->ssl == NULL ||
      SSL_set_fd(conn->ssl, conn->sockfd) <= 0 ||
      SSL_accept(conn->ssl) <= 0
    ) {
      if (conn->ssl != NULL) {
        SSL_shutdown(conn->ssl);
        SSL_free(conn->ssl);
      }
      close(conn->sockfd);
      free(conn);
      pthread_exit(0);
    }
  }
  else {
    unsigned char peek_byte = 0;
    ssize_t read = recv(conn->sockfd, &peek_byte, 1, MSG_PEEK);
    if (read > 0) {
      // 0x16 = TLS Record Type: Handshake (ClientHello)
      // Anything < 32 is non-printable ASCII (not valid HTTP method)
      if (peek_byte == 0x16 || peek_byte < 32) {
        close(conn->sockfd);
        free(conn);
        pthread_exit(0);
      }
    }
  }
  if (conn->sock->fn != NULL) {
    sock_err_t err = conn->sock->fn(conn->sock, conn);
    if (err != SOCK_ERR_OK) {
      if (conn->ssl != NULL) {
        SSL_shutdown(conn->ssl);
        SSL_free(conn->ssl);
      }
      close(conn->sockfd);
      free(conn);
      pthread_exit(0);
    }
  }
  if (conn->ssl != NULL) {
    SSL_shutdown(conn->ssl);
    SSL_free(conn->ssl);
  }
  close(conn->sockfd);
  free(conn);
  pthread_exit(0);
}

// @func _sock_server_handle
// @internal
void *_sock_server_handle(void *ptr) {
  sock_t *self = (sock_t *) ptr;
  struct pollfd fds[self->binds_len];
  for (size_t i = 0; i < self->binds_len; i++) {
    fds[i].fd = self->binds[i].sockfd;
    fds[i].events = POLLIN | POLLPRI;
  }
  while (!self->quit) {
    struct timespec sleep_req, sleep_rem;
    sleep_req.tv_sec = 0;
    sleep_req.tv_nsec = SOCK_SERVER_SLEEP_TIME;
    nanosleep(&sleep_req, &sleep_rem);
    if (poll(fds, self->binds_len, SOCK_SERVER_POLL_TIME)) {
      for (size_t i = 0; i < self->binds_len; i++) {
        if (fds[i].revents & POLLIN) {
          sock_conn_t *conn = (sock_conn_t *) malloc(sizeof(sock_conn_t));
          conn->addr_len = sizeof(conn->addr);
          conn->sockfd = accept(self->binds[i].sockfd, &conn->addr, (socklen_t *) &conn->addr_len);
          conn->curr_bind = &self->binds[i];
          conn->ssl = NULL;
          conn->sock = self;
          if (conn->sockfd <= 0) {
            free(conn);
          }
          else {
            pthread_t thread;
            pthread_attr_t thread_attr;
            pthread_attr_init(&thread_attr);
            pthread_attr_setdetachstate(&thread_attr, PTHREAD_CREATE_DETACHED);
            pthread_create(&thread, &thread_attr, _sock_client_handle, (void *) conn);
            pthread_attr_destroy(&thread_attr);
          }
        }
      }
    }
  }
  pthread_exit(0);
}

// @func _sock_tls_sni_callback
// @internal
int _sock_tls_sni_callback(SSL *ssl, int *al, void *arg) {
  (void) al;
  sock_conn_t *conn = (sock_conn_t *) arg;
  const char *hostname = SSL_get_servername(ssl, 0);
  if (hostname != NULL) {
    for (size_t i = 0; i < conn->sock->binds_len; i++) {
      for (size_t j = 0; j < conn->sock->binds[i].hosts_len; j++) {
        sock_host_t *sock_host = &conn->sock->binds[i].hosts[j];
        if (strcmp(sock_host->hostname, hostname) == 0) {
          conn->curr_host = sock_host;
          SSL_set_SSL_CTX(ssl, sock_host->ssl_ctx);
          return SSL_TLSEXT_ERR_OK;
        }
      }
    }
  }
  return SSL_TLSEXT_ERR_NOACK;
}

// @impl sock_bind
sock_err_t sock_bind(sock_t *self, char *hostname, int port, sock_host_t *hosts, int hosts_len) {
  self->binds = (sock_bind_t *) realloc(self->binds, sizeof(sock_bind_t) * (self->binds_len + 1));
  sock_bind_t *sock_bind = &self->binds[self->binds_len];
  sock_bind->sockfd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  sock_bind->port = port;
  if (sock_bind->sockfd <= 0) {
    return SOCK_ERR_NO_SOCKET;
  }
  struct hostent *host = gethostbyname(hostname);
  if (!host) {
    return SOCK_ERR_UNKNOWN_HOST;
  }
  struct sockaddr_in addr;
  addr.sin_family = AF_INET;
  memcpy(&addr.sin_addr, host->h_addr_list[0], host->h_length);
  addr.sin_port = htons(port);
  int enable = 1;
  if (setsockopt(sock_bind->sockfd, SOL_SOCKET, SO_REUSEADDR, &enable, sizeof(int)) < 0) {
    return SOCK_ERR_NO_ADDR_REUSE;
  }
  if (bind(sock_bind->sockfd, (struct sockaddr *) &addr, sizeof(struct sockaddr_in)) < 0) {
    return SOCK_ERR_ADDR_IN_USE;
  }
  if (listen(sock_bind->sockfd, SOCK_SERVER_BACKLOG) < 0) {
    return SOCK_ERR_NO_LISTEN;
  }
  for (int i = 0; i < hosts_len; i++) {
    sock_host_t *sock_host = &hosts[i];
    sock_host->ssl_ctx = NULL;
    if (sock_host->certificate != NULL && sock_host->private_key != NULL) {
      const SSL_METHOD *method = TLS_server_method();
      sock_host->ssl_ctx = SSL_CTX_new(method);
      if (!sock_host->ssl_ctx) {
        return SOCK_ERR_NO_SSL_CONTEXT;
      }
      if (SSL_CTX_use_certificate_chain_file(sock_host->ssl_ctx, sock_host->certificate) <= 0) {
        return SOCK_ERR_INVALID_CERTIFICATE;
      }
      if (SSL_CTX_use_PrivateKey_file(sock_host->ssl_ctx, sock_host->private_key, SSL_FILETYPE_PEM) <= 0) {
        return SOCK_ERR_INVALID_PRIVATE_KEY;
      }
    }
  }
  sock_bind->hosts = hosts;
  sock_bind->hosts_len = hosts_len;
  self->binds_len++;
  return SOCK_ERR_OK;
}

// @impl sock_listen
sock_err_t sock_listen(sock_t *self) {
  signal(SIGPIPE, SIG_IGN);
  const SSL_METHOD *method = TLS_server_method();
  self->ssl_ctx = SSL_CTX_new(method);
  if (!self->ssl_ctx) {
    return SOCK_ERR_NO_SSL_CONTEXT;
  }
  SSL_CTX_set_tlsext_servername_callback(self->ssl_ctx, _sock_tls_sni_callback);
  pthread_create(&self->thread, 0, _sock_server_handle, (void *) self);
  return SOCK_ERR_OK;
}

// @impl sock_bind_listen
sock_err_t sock_bind_listen(sock_t *self, char *hostname, int port) {
  sock_err_t err = sock_bind(self, hostname, port, NULL, 0);
  if (err != SOCK_ERR_OK) {
    return err;
  }
  return sock_listen(self);
}

// @impl sock_close
void sock_close(sock_t *self) {
  self->quit = true;
  pthread_join(self->thread, NULL);
  for (size_t i = 0; i < self->binds_len; i++) {
    close(self->binds[i].sockfd);
  }
}

#endif // SO_SOCK_IMPL
#endif // _SO_SOCK_H
