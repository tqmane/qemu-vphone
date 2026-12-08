#ifndef QEMU_VIRTIO_VSOCK_UDS_H
#define QEMU_VIRTIO_VSOCK_UDS_H

#include "hw/virtio/virtio.h"
#include "qom/object.h"
#include "qemu/queue.h"

#define TYPE_VIRTIO_VSOCK_UDS "virtio-vsock-uds-device"
OBJECT_DECLARE_SIMPLE_TYPE(VirtIOVSockUDS, VIRTIO_VSOCK_UDS)

typedef struct VsockUdsConn VsockUdsConn;

struct VirtIOVSockUDS {
    VirtIODevice parent_obj;

    uint64_t guest_cid;
    char *uds_path;

    VirtQueue *rx_vq;
    VirtQueue *tx_vq;
    VirtQueue *event_vq;

    int listen_fd;
    uint32_t next_host_port;

    GQueue *rx_queue;
    QLIST_HEAD(, VsockUdsConn) conns;
};

#endif /* QEMU_VIRTIO_VSOCK_UDS_H */
