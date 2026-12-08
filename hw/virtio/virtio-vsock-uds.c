/*
 * Userspace VirtIO vsock device backed by a Firecracker-style Unix domain socket.
 *
 * Host clients connect to `uds-path`, send "CONNECT <guest_port>\n", and receive
 * "OK <host_port>\n" once the guest responds with VIRTIO_VSOCK_OP_RESPONSE.
 * Guest-initiated connections to port P connect to "<uds-path>_P".
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <fcntl.h>
#include "qapi/error.h"
#include "qemu/bswap.h"
#include "qemu/error-report.h"
#include "qemu/iov.h"
#include "qemu/main-loop.h"
#include "qemu/module.h"
#include "hw/qdev-properties.h"
#include "hw/virtio/virtio-vsock-uds.h"
#include "standard-headers/linux/virtio_vsock.h"

#define VSOCK_UDS_HOST_CID       2ULL
#define VSOCK_UDS_VQ_SIZE        256
#define VSOCK_UDS_BUF_ALLOC      (512 * 1024)
#define VSOCK_UDS_MAX_RX_CHUNK   (64 * 1024)
#define VSOCK_UDS_RX_QUEUE_LIMIT 128

typedef enum {
    CONN_HANDSHAKE = 0,
    CONN_WAIT_RESPONSE,
    CONN_ESTABLISHED,
} VsockConnState;

typedef struct VsockPkt {
    struct virtio_vsock_hdr hdr;
    uint8_t *data;
    size_t len;
    size_t offset;
} VsockPkt;

struct VsockUdsConn {
    VirtIOVSockUDS *dev;
    int fd;
    VsockConnState state;
    uint32_t host_port;
    uint32_t guest_port;

    char hs_buf[128];
    size_t hs_len;

    uint32_t buf_alloc;
    uint32_t fwd_cnt;
    uint32_t last_reported_fwd_cnt;
    uint32_t tx_cnt;
    uint32_t peer_buf_alloc;
    uint32_t peer_fwd_cnt;
    bool credit_req_sent;

    bool host_eof;
    bool peer_shut_send;
    bool host_shut_wr_done;

    GByteArray *out_buf;

    QLIST_ENTRY(VsockUdsConn) next;
};

static void vsock_flush_rx(VirtIOVSockUDS *s);
static void vsock_conn_update_handlers(VsockUdsConn *c);
static void vsock_conn_close(VsockUdsConn *c, bool send_rst);

static void vsock_pkt_free(VsockPkt *p)
{
    if (!p) {
        return;
    }
    g_free(p->data);
    g_free(p);
}

static uint32_t vsock_peer_credit(const VsockUdsConn *c)
{
    uint32_t inflight = c->tx_cnt - c->peer_fwd_cnt;
    if (inflight >= c->peer_buf_alloc) {
        return 0;
    }
    return c->peer_buf_alloc - inflight;
}

static void vsock_enqueue_pkt(VirtIOVSockUDS *s,
                              uint32_t src_port, uint32_t dst_port,
                              uint16_t op, uint32_t flags,
                              uint32_t buf_alloc, uint32_t fwd_cnt,
                              const void *data, size_t len)
{
    VsockPkt *p = g_new0(VsockPkt, 1);
    p->hdr.src_cid = VSOCK_UDS_HOST_CID;
    p->hdr.dst_cid = s->guest_cid;
    p->hdr.src_port = src_port;
    p->hdr.dst_port = dst_port;
    p->hdr.len = (uint32_t)len;
    p->hdr.type = VIRTIO_VSOCK_TYPE_STREAM;
    p->hdr.op = op;
    p->hdr.flags = flags;
    p->hdr.buf_alloc = buf_alloc;
    p->hdr.fwd_cnt = fwd_cnt;
    if (len > 0 && data) {
        p->data = g_memdup2(data, len);
        p->len = len;
    }
    g_queue_push_tail(s->rx_queue, p);
    vsock_flush_rx(s);
}

static void vsock_send_credit_update(VsockUdsConn *c)
{
    c->last_reported_fwd_cnt = c->fwd_cnt;
    vsock_enqueue_pkt(c->dev, c->host_port, c->guest_port,
                      VIRTIO_VSOCK_OP_CREDIT_UPDATE, 0,
                      c->buf_alloc, c->fwd_cnt, NULL, 0);
}

static VsockUdsConn *vsock_find_conn(VirtIOVSockUDS *s,
                                     uint32_t host_port, uint32_t guest_port)
{
    VsockUdsConn *c;
    QLIST_FOREACH(c, &s->conns, next) {
        if (c->state != CONN_HANDSHAKE &&
            c->host_port == host_port && c->guest_port == guest_port) {
            return c;
        }
    }
    return NULL;
}

static uint32_t vsock_alloc_host_port(VirtIOVSockUDS *s)
{
    for (int tries = 0; tries < 50000; tries++) {
        uint32_t port = s->next_host_port++;
        if (s->next_host_port >= 60000) {
            s->next_host_port = 10000;
        }
        bool used = false;
        VsockUdsConn *c;
        QLIST_FOREACH(c, &s->conns, next) {
            if (c->host_port == port) {
                used = true;
                break;
            }
        }
        if (!used) {
            return port;
        }
    }
    return 10000;
}

static void vsock_conn_write_cb(void *opaque)
{
    VsockUdsConn *c = opaque;

    while (c->out_buf->len > 0) {
        ssize_t n = write(c->fd, c->out_buf->data, c->out_buf->len);
        if (n > 0) {
            g_byte_array_remove_range(c->out_buf, 0, (guint)n);
            c->fwd_cnt += (uint32_t)n;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            vsock_conn_close(c, true);
            return;
        }
    }

    if (c->state == CONN_ESTABLISHED &&
        (uint32_t)(c->fwd_cnt - c->last_reported_fwd_cnt) >= c->buf_alloc / 4) {
        vsock_send_credit_update(c);
    }

    if (c->out_buf->len == 0 && c->peer_shut_send && !c->host_shut_wr_done) {
        shutdown(c->fd, SHUT_WR);
        c->host_shut_wr_done = true;
        if (c->host_eof) {
            vsock_conn_close(c, true);
            return;
        }
    }

    vsock_conn_update_handlers(c);
}

static void vsock_conn_read_cb(void *opaque)
{
    VsockUdsConn *c = opaque;
    VirtIOVSockUDS *s = c->dev;

    if (c->state == CONN_HANDSHAKE) {
        while (c->hs_len < sizeof(c->hs_buf) - 1) {
            char ch;
            ssize_t n = read(c->fd, &ch, 1);
            if (n == 1) {
                c->hs_buf[c->hs_len++] = ch;
                if (ch == '\n') {
                    c->hs_buf[c->hs_len] = 0;
                    unsigned long port = 0;
                    if (sscanf(c->hs_buf, "CONNECT %lu", &port) == 1 &&
                        port > 0 && port <= UINT32_MAX) {
                        c->host_port = vsock_alloc_host_port(s);
                        c->guest_port = (uint32_t)port;
                        c->state = CONN_WAIT_RESPONSE;
                        vsock_conn_update_handlers(c);
                        vsock_enqueue_pkt(s, c->host_port, c->guest_port,
                                          VIRTIO_VSOCK_OP_REQUEST, 0,
                                          c->buf_alloc, c->fwd_cnt, NULL, 0);
                        return;
                    } else {
                        vsock_conn_close(c, false);
                        return;
                    }
                }
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return;
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                vsock_conn_close(c, false);
                return;
            }
        }
        vsock_conn_close(c, false);
        return;
    }

    if (c->state != CONN_ESTABLISHED || c->host_eof) {
        vsock_conn_update_handlers(c);
        return;
    }

    if (g_queue_get_length(s->rx_queue) >= VSOCK_UDS_RX_QUEUE_LIMIT) {
        vsock_conn_update_handlers(c);
        return;
    }

    uint32_t credit = vsock_peer_credit(c);
    if (credit == 0) {
        if (!c->credit_req_sent) {
            c->credit_req_sent = true;
            vsock_enqueue_pkt(s, c->host_port, c->guest_port,
                              VIRTIO_VSOCK_OP_CREDIT_REQUEST, 0,
                              c->buf_alloc, c->fwd_cnt, NULL, 0);
        }
        vsock_conn_update_handlers(c);
        return;
    }

    uint8_t buf[VSOCK_UDS_MAX_RX_CHUNK];
    size_t want = MIN(sizeof(buf), (size_t)credit);
    ssize_t n = read(c->fd, buf, want);
    if (n > 0) {
        c->tx_cnt += (uint32_t)n;
        c->credit_req_sent = false;
        vsock_enqueue_pkt(s, c->host_port, c->guest_port,
                          VIRTIO_VSOCK_OP_RW, 0,
                          c->buf_alloc, c->fwd_cnt, buf, (size_t)n);
        vsock_conn_update_handlers(c);
    } else if (n == 0) {
        c->host_eof = true;
        vsock_enqueue_pkt(s, c->host_port, c->guest_port,
                          VIRTIO_VSOCK_OP_SHUTDOWN, VIRTIO_VSOCK_SHUTDOWN_SEND,
                          c->buf_alloc, c->fwd_cnt, NULL, 0);
        if (c->peer_shut_send && c->out_buf->len == 0) {
            vsock_conn_close(c, true);
            return;
        }
        vsock_conn_update_handlers(c);
    } else if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        /* wait */
    } else {
        vsock_conn_close(c, true);
    }
}

static void vsock_conn_update_handlers(VsockUdsConn *c)
{
    if (c->fd < 0) {
        return;
    }
    IOHandler *rd = NULL;
    IOHandler *wr = NULL;

    if (c->state == CONN_HANDSHAKE) {
        rd = vsock_conn_read_cb;
    } else if (c->state == CONN_ESTABLISHED && !c->host_eof) {
        if (g_queue_get_length(c->dev->rx_queue) < VSOCK_UDS_RX_QUEUE_LIMIT &&
            vsock_peer_credit(c) > 0) {
            rd = vsock_conn_read_cb;
        }
    }

    if (c->out_buf->len > 0) {
        wr = vsock_conn_write_cb;
    }

    qemu_set_fd_handler(c->fd, rd, wr, c);
}

static void vsock_conn_close(VsockUdsConn *c, bool send_rst)
{
    VirtIOVSockUDS *s = c->dev;
    if (c->fd >= 0) {
        qemu_set_fd_handler(c->fd, NULL, NULL, NULL);
        close(c->fd);
        c->fd = -1;
    }
    if (send_rst && c->state != CONN_HANDSHAKE) {
        vsock_enqueue_pkt(s, c->host_port, c->guest_port,
                          VIRTIO_VSOCK_OP_RST, 0,
                          c->buf_alloc, c->fwd_cnt, NULL, 0);
    }
    QLIST_REMOVE(c, next);
    if (c->out_buf) {
        g_byte_array_unref(c->out_buf);
    }
    g_free(c);
}

static void vsock_wake_readers(VirtIOVSockUDS *s)
{
    VsockUdsConn *c;
    QLIST_FOREACH(c, &s->conns, next) {
        vsock_conn_update_handlers(c);
    }
}

static void vsock_flush_rx(VirtIOVSockUDS *s)
{
    VirtIODevice *vdev = VIRTIO_DEVICE(s);
    bool notified = false;

    if (!(vdev->status & VIRTIO_CONFIG_S_DRIVER_OK)) {
        return;
    }

    while (!g_queue_is_empty(s->rx_queue)) {
        VirtQueueElement *elem = virtqueue_pop(s->rx_vq, sizeof(VirtQueueElement));
        if (!elem) {
            break;
        }

        size_t cap = iov_size(elem->in_sg, elem->in_num);
        if (cap < sizeof(struct virtio_vsock_hdr)) {
            virtqueue_push(s->rx_vq, elem, 0);
            g_free(elem);
            notified = true;
            continue;
        }

        VsockPkt *p = g_queue_peek_head(s->rx_queue);
        size_t rem = p->len - p->offset;
        size_t chunk = MIN(rem, cap - sizeof(struct virtio_vsock_hdr));

        struct virtio_vsock_hdr wire;
        wire.src_cid   = cpu_to_le64(p->hdr.src_cid);
        wire.dst_cid   = cpu_to_le64(p->hdr.dst_cid);
        wire.src_port  = cpu_to_le32(p->hdr.src_port);
        wire.dst_port  = cpu_to_le32(p->hdr.dst_port);
        wire.len       = cpu_to_le32((uint32_t)chunk);
        wire.type      = cpu_to_le16(p->hdr.type);
        wire.op        = cpu_to_le16(p->hdr.op);
        wire.flags     = cpu_to_le32(p->hdr.flags);
        wire.buf_alloc = cpu_to_le32(p->hdr.buf_alloc);
        wire.fwd_cnt   = cpu_to_le32(p->hdr.fwd_cnt);

        iov_from_buf(elem->in_sg, elem->in_num, 0, &wire, sizeof(wire));
        if (chunk > 0) {
            iov_from_buf(elem->in_sg, elem->in_num, sizeof(wire),
                         p->data + p->offset, chunk);
            p->offset += chunk;
        }

        if (p->offset >= p->len) {
            g_queue_pop_head(s->rx_queue);
            vsock_pkt_free(p);
        }

        virtqueue_push(s->rx_vq, elem, sizeof(wire) + chunk);
        g_free(elem);
        notified = true;
    }

    if (notified) {
        virtio_notify(vdev, s->rx_vq);
        vsock_wake_readers(s);
    }
}

static void vsock_handle_rx(VirtIODevice *vdev, VirtQueue *vq)
{
    VirtIOVSockUDS *s = VIRTIO_VSOCK_UDS(vdev);
    vsock_flush_rx(s);
}

static void vsock_handle_guest_request(VirtIOVSockUDS *s,
                                       uint32_t guest_port, uint32_t host_port,
                                       uint32_t peer_buf_alloc, uint32_t peer_fwd_cnt)
{
    if (!s->uds_path) {
        vsock_enqueue_pkt(s, host_port, guest_port, VIRTIO_VSOCK_OP_RST, 0,
                          VSOCK_UDS_BUF_ALLOC, 0, NULL, 0);
        return;
    }

    g_autofree char *target = g_strdup_printf("%s_%u", s->uds_path, host_port);
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    if (strlen(target) >= sizeof(sun.sun_path)) {
        vsock_enqueue_pkt(s, host_port, guest_port, VIRTIO_VSOCK_OP_RST, 0,
                          VSOCK_UDS_BUF_ALLOC, 0, NULL, 0);
        return;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        vsock_enqueue_pkt(s, host_port, guest_port, VIRTIO_VSOCK_OP_RST, 0,
                          VSOCK_UDS_BUF_ALLOC, 0, NULL, 0);
        return;
    }
    sun.sun_family = AF_UNIX;
    strcpy(sun.sun_path, target);
    if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) < 0) {
        close(fd);
        vsock_enqueue_pkt(s, host_port, guest_port, VIRTIO_VSOCK_OP_RST, 0,
                          VSOCK_UDS_BUF_ALLOC, 0, NULL, 0);
        return;
    }
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);

    VsockUdsConn *c = g_new0(VsockUdsConn, 1);
    c->dev = s;
    c->fd = fd;
    c->state = CONN_ESTABLISHED;
    c->host_port = host_port;
    c->guest_port = guest_port;
    c->buf_alloc = VSOCK_UDS_BUF_ALLOC;
    c->peer_buf_alloc = peer_buf_alloc;
    c->peer_fwd_cnt = peer_fwd_cnt;
    c->out_buf = g_byte_array_new();
    QLIST_INSERT_HEAD(&s->conns, c, next);

    vsock_enqueue_pkt(s, c->host_port, c->guest_port,
                      VIRTIO_VSOCK_OP_RESPONSE, 0,
                      c->buf_alloc, c->fwd_cnt, NULL, 0);
    vsock_conn_update_handlers(c);
}

static void vsock_handle_tx(VirtIODevice *vdev, VirtQueue *vq)
{
    VirtIOVSockUDS *s = VIRTIO_VSOCK_UDS(vdev);
    VirtQueueElement *elem;
    bool notified = false;

    while ((elem = virtqueue_pop(vq, sizeof(VirtQueueElement))) != NULL) {
        struct virtio_vsock_hdr wire;
        size_t total = iov_size(elem->out_sg, elem->out_num);
        if (total < sizeof(wire)) {
            virtqueue_push(vq, elem, 0);
            g_free(elem);
            notified = true;
            continue;
        }
        iov_to_buf(elem->out_sg, elem->out_num, 0, &wire, sizeof(wire));

        uint32_t src_port       = le32_to_cpu(wire.src_port);
        uint32_t dst_port       = le32_to_cpu(wire.dst_port);
        uint32_t len            = le32_to_cpu(wire.len);
        uint16_t type           = le16_to_cpu(wire.type);
        uint16_t op             = le16_to_cpu(wire.op);
        uint32_t flags          = le32_to_cpu(wire.flags);
        uint32_t peer_buf_alloc = le32_to_cpu(wire.buf_alloc);
        uint32_t peer_fwd_cnt   = le32_to_cpu(wire.fwd_cnt);

        size_t avail = total - sizeof(wire);
        if (len > avail) {
            len = (uint32_t)avail;
        }
        g_autofree uint8_t *payload = NULL;
        if (len > 0) {
            payload = g_malloc(len);
            iov_to_buf(elem->out_sg, elem->out_num, sizeof(wire), payload, len);
        }

        virtqueue_push(vq, elem, 0);
        g_free(elem);
        notified = true;

        if (type != VIRTIO_VSOCK_TYPE_STREAM) {
            continue;
        }

        VsockUdsConn *c = vsock_find_conn(s, dst_port, src_port);
        switch (op) {
        case VIRTIO_VSOCK_OP_REQUEST:
            if (c) {
                vsock_conn_close(c, false);
            }
            vsock_handle_guest_request(s, src_port, dst_port,
                                       peer_buf_alloc, peer_fwd_cnt);
            break;

        case VIRTIO_VSOCK_OP_RESPONSE:
            if (c && c->state == CONN_WAIT_RESPONSE) {
                c->peer_buf_alloc = peer_buf_alloc;
                c->peer_fwd_cnt = peer_fwd_cnt;
                c->state = CONN_ESTABLISHED;
                char ok[64];
                int n = snprintf(ok, sizeof(ok), "OK %u\n", c->host_port);
                g_byte_array_append(c->out_buf, (const guint8 *)ok, (guint)n);
                ssize_t w = write(c->fd, c->out_buf->data, c->out_buf->len);
                if (w > 0) {
                    g_byte_array_remove_range(c->out_buf, 0, (guint)w);
                }
                vsock_conn_update_handlers(c);
            } else {
                vsock_enqueue_pkt(s, dst_port, src_port, VIRTIO_VSOCK_OP_RST, 0,
                                  VSOCK_UDS_BUF_ALLOC, 0, NULL, 0);
            }
            break;

        case VIRTIO_VSOCK_OP_RW:
            if (c && c->state == CONN_ESTABLISHED) {
                c->peer_buf_alloc = peer_buf_alloc;
                c->peer_fwd_cnt = peer_fwd_cnt;
                if (len > 0) {
                    g_byte_array_append(c->out_buf, payload, len);
                    vsock_conn_write_cb(c);
                } else {
                    vsock_conn_update_handlers(c);
                }
            } else {
                vsock_enqueue_pkt(s, dst_port, src_port, VIRTIO_VSOCK_OP_RST, 0,
                                  VSOCK_UDS_BUF_ALLOC, 0, NULL, 0);
            }
            break;

        case VIRTIO_VSOCK_OP_CREDIT_UPDATE:
            if (c) {
                c->peer_buf_alloc = peer_buf_alloc;
                c->peer_fwd_cnt = peer_fwd_cnt;
                if (vsock_peer_credit(c) > 0) {
                    c->credit_req_sent = false;
                }
                vsock_conn_update_handlers(c);
            }
            break;

        case VIRTIO_VSOCK_OP_CREDIT_REQUEST:
            if (c) {
                c->peer_buf_alloc = peer_buf_alloc;
                c->peer_fwd_cnt = peer_fwd_cnt;
                vsock_send_credit_update(c);
            }
            break;

        case VIRTIO_VSOCK_OP_SHUTDOWN:
            if (c) {
                if (flags & VIRTIO_VSOCK_SHUTDOWN_SEND) {
                    c->peer_shut_send = true;
                    if (c->out_buf->len == 0 && !c->host_shut_wr_done) {
                        shutdown(c->fd, SHUT_WR);
                        c->host_shut_wr_done = true;
                    }
                }
                if ((c->peer_shut_send && c->host_eof && c->out_buf->len == 0) ||
                    ((flags & (VIRTIO_VSOCK_SHUTDOWN_RCV | VIRTIO_VSOCK_SHUTDOWN_SEND)) ==
                     (VIRTIO_VSOCK_SHUTDOWN_RCV | VIRTIO_VSOCK_SHUTDOWN_SEND) &&
                     c->out_buf->len == 0)) {
                    vsock_conn_close(c, true);
                } else {
                    vsock_conn_update_handlers(c);
                }
            }
            break;

        case VIRTIO_VSOCK_OP_RST:
            if (c) {
                vsock_conn_close(c, false);
            }
            break;

        default:
            break;
        }
    }

    if (notified) {
        virtio_notify(vdev, vq);
    }
}

static void vsock_handle_event(VirtIODevice *vdev, VirtQueue *vq)
{
}

static void vsock_accept_cb(void *opaque)
{
    VirtIOVSockUDS *s = opaque;
    for (;;) {
        int fd = accept(s->listen_fd, NULL, NULL);
        if (fd < 0) {
            break;
        }
        fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
        VsockUdsConn *c = g_new0(VsockUdsConn, 1);
        c->dev = s;
        c->fd = fd;
        c->state = CONN_HANDSHAKE;
        c->buf_alloc = VSOCK_UDS_BUF_ALLOC;
        c->out_buf = g_byte_array_new();
        QLIST_INSERT_HEAD(&s->conns, c, next);
        vsock_conn_update_handlers(c);
    }
}

static void vsock_get_config(VirtIODevice *vdev, uint8_t *config)
{
    VirtIOVSockUDS *s = VIRTIO_VSOCK_UDS(vdev);
    struct virtio_vsock_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    stq_le_p(&cfg.guest_cid, s->guest_cid);
    memcpy(config, &cfg, sizeof(cfg));
}

static uint64_t vsock_get_features(VirtIODevice *vdev, uint64_t features, Error **errp)
{
    return features;
}

static int vsock_set_status(VirtIODevice *vdev, uint8_t status)
{
    VirtIOVSockUDS *s = VIRTIO_VSOCK_UDS(vdev);
    if (status & VIRTIO_CONFIG_S_DRIVER_OK) {
        vsock_flush_rx(s);
    }
    return 0;
}

static void vsock_reset(VirtIODevice *vdev)
{
    VirtIOVSockUDS *s = VIRTIO_VSOCK_UDS(vdev);
    VsockUdsConn *c, *next;
    QLIST_FOREACH_SAFE(c, &s->conns, next, next) {
        vsock_conn_close(c, false);
    }
    while (!g_queue_is_empty(s->rx_queue)) {
        vsock_pkt_free(g_queue_pop_head(s->rx_queue));
    }
}

static void vsock_device_realize(DeviceState *dev, Error **errp)
{
    VirtIODevice *vdev = VIRTIO_DEVICE(dev);
    VirtIOVSockUDS *s = VIRTIO_VSOCK_UDS(dev);

    if (s->guest_cid <= 2) {
        error_setg(errp, "guest-cid must be > 2");
        return;
    }

    virtio_init(vdev, VIRTIO_ID_VSOCK, sizeof(struct virtio_vsock_config));
    s->rx_vq    = virtio_add_queue(vdev, VSOCK_UDS_VQ_SIZE, vsock_handle_rx);
    s->tx_vq    = virtio_add_queue(vdev, VSOCK_UDS_VQ_SIZE, vsock_handle_tx);
    s->event_vq = virtio_add_queue(vdev, VSOCK_UDS_VQ_SIZE, vsock_handle_event);

    s->rx_queue = g_queue_new();
    QLIST_INIT(&s->conns);
    s->next_host_port = 10000;
    s->listen_fd = -1;

    if (s->uds_path && s->uds_path[0]) {
        struct sockaddr_un sun;
        memset(&sun, 0, sizeof(sun));
        if (strlen(s->uds_path) >= sizeof(sun.sun_path)) {
            error_setg(errp, "uds-path too long: %s", s->uds_path);
            virtio_cleanup(vdev);
            return;
        }
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) {
            error_setg_errno(errp, errno, "virtio-vsock-uds: socket()");
            virtio_cleanup(vdev);
            return;
        }
        unlink(s->uds_path);
        sun.sun_family = AF_UNIX;
        strcpy(sun.sun_path, s->uds_path);
        if (bind(fd, (struct sockaddr *)&sun, sizeof(sun)) < 0) {
            error_setg_errno(errp, errno, "virtio-vsock-uds: bind(%s)", s->uds_path);
            close(fd);
            virtio_cleanup(vdev);
            return;
        }
        if (listen(fd, 64) < 0) {
            error_setg_errno(errp, errno, "virtio-vsock-uds: listen(%s)", s->uds_path);
            close(fd);
            unlink(s->uds_path);
            virtio_cleanup(vdev);
            return;
        }
        fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
        s->listen_fd = fd;
        qemu_set_fd_handler(s->listen_fd, vsock_accept_cb, NULL, s);
    }
}

static void vsock_device_unrealize(DeviceState *dev)
{
    VirtIODevice *vdev = VIRTIO_DEVICE(dev);
    VirtIOVSockUDS *s = VIRTIO_VSOCK_UDS(dev);

    vsock_reset(vdev);
    if (s->listen_fd >= 0) {
        qemu_set_fd_handler(s->listen_fd, NULL, NULL, NULL);
        close(s->listen_fd);
        s->listen_fd = -1;
        if (s->uds_path && s->uds_path[0]) {
            unlink(s->uds_path);
        }
    }
    if (s->rx_queue) {
        g_queue_free(s->rx_queue);
        s->rx_queue = NULL;
    }
    virtio_del_queue(vdev, 0);
    virtio_del_queue(vdev, 1);
    virtio_del_queue(vdev, 2);
    virtio_cleanup(vdev);
}

static const Property vsock_uds_properties[] = {
    DEFINE_PROP_UINT64("guest-cid", VirtIOVSockUDS, guest_cid, 3),
    DEFINE_PROP_STRING("uds-path", VirtIOVSockUDS, uds_path),
};

static void vsock_uds_class_init(ObjectClass *klass, const void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    VirtioDeviceClass *vdc = VIRTIO_DEVICE_CLASS(klass);

    device_class_set_props(dc, vsock_uds_properties);
    set_bit(DEVICE_CATEGORY_MISC, dc->categories);
    vdc->realize = vsock_device_realize;
    vdc->unrealize = vsock_device_unrealize;
    vdc->get_features = vsock_get_features;
    vdc->get_config = vsock_get_config;
    vdc->set_status = vsock_set_status;
    vdc->reset = vsock_reset;
}

static const TypeInfo vsock_uds_info = {
    .name = TYPE_VIRTIO_VSOCK_UDS,
    .parent = TYPE_VIRTIO_DEVICE,
    .instance_size = sizeof(VirtIOVSockUDS),
    .class_init = vsock_uds_class_init,
};

static void virtio_vsock_uds_register_types(void)
{
    type_register_static(&vsock_uds_info);
}

type_init(virtio_vsock_uds_register_types)
