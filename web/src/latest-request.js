// Cancellation saves work; the identity check also rejects responses already in flight.
export function latestRequest() {
  let current = null;
  function cancel() {
    current?.abort();
    current = null;
  }
  return {
    cancel,
    start() {
      cancel();
      const controller = new AbortController();
      current = controller;
      return {signal: controller.signal, isCurrent: () => current === controller};
    },
  };
}
