# Native SETI client

`gnunet-seti-client-host` drives the official local IPC for set intersection.
The caller supplies the endpoint and clock, polls the client and owns the
returned results.

## Set and listener

`Client::new_set(instance, source, limits, create_until)` owns one set MQ. Drive
it until CREATE is `Written`, then use `add`, `evaluate` or `accept`. ADD and
CREATE have no service acknowledgement. Only a RESULT carries FAILURE, DONE or
an element. Returned results preserve the service's frames and `current_size`.

`Client::new_listener` owns a separate finite listener intent. Each `Incoming`
belongs to its original listener epoch. A different set MQ may accept it, but
its lifetime is measured in the listener's clock domain. If the listener is lost
before ACCEPT is fully written, the set cancels that attempt. Dropping or
expiring a suggestion causes REJECT when the listener is driven.

## Cancellation and source loss

Cancellation removes only wholly unwritten frames. Partial frames and CANCEL
drain on the same MQ by the original expiry plus the configured grace.
`CancelSubmitted` records a local write. Source or clock failure closes the
affected MQ before making the original operations' `Unsent` or `Unknown` ends
available. Sets cannot reconnect or replay. `reconnect_listener` may restore a
still-live listen intent on a new epoch; earlier suggestions remain invalid.

## Result format and bounds

`Limits::result_layout` selects `Packed20` or `Aligned24` (the default is native).
`Limits::element_type_order` selects network order or the native C producer's
element type order. `ResultRecord::element()` applies that byte order to element
types. `ResultRecord::bytes()` returns the original frame, including on terminal
results. `raw_element_type()` exposes the type field in network byte order,
before applying the producer profile. `Incoming::context()` and
`ResultRecord::element()` borrow from the original frame.

Operation and suggestion storage grows within the configured limits. The client
reserves space for each operation's local end before queuing its request. Large
suggestions and results keep their receive allocation. Pending suggestions are
charged by retained capacity; a suggestion that does not fit stays on the
listener while queued REJECT or CANCEL writes can drain.
