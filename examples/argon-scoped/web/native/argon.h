#include <stddef.h>
// One handle per request, single owner. Inputs are borrowed for the call.
// ar_bytes returns a borrow valid until the next mutation. Copy before reset.
// All int results are zero for success or the HTTP error to send.
typedef struct ar_tx ar_tx;
int ar_init(void);
ar_tx *ar_new(void);
void ar_free(ar_tx *);
int ar_header(ar_tx *, const void *, size_t, const void *, size_t);
int ar_add(ar_tx *, const void *, size_t);
int ar_request(ar_tx *, const void *, size_t, const void *, size_t);
const unsigned char *ar_bytes(const ar_tx *, int cookie, size_t *);
void ar_reset(ar_tx *);
int ar_response(ar_tx *, int);
