self.addEventListener('push', event => {
  let payload = {};
  try {
    payload = event.data ? event.data.json() : {};
  } catch {
    payload = { title: 'GrainFlow', body: 'You have a new update.' };
  }
  event.waitUntil(self.registration.showNotification(payload.title || 'GrainFlow', {
    body: payload.body || 'A new mill request is waiting for approval.',
    data: { url: payload.url || '/?owner-requests=1' },
    tag: 'grainflow-mill-approval'
  }));
});

self.addEventListener('notificationclick', event => {
  event.notification.close();
  const targetUrl = new URL(event.notification.data?.url || '/?owner-requests=1', self.location.origin).href;
  event.waitUntil((async () => {
    const clients = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const client of clients) {
      if (new URL(client.url).origin === self.location.origin) {
        await client.navigate(targetUrl);
        return client.focus();
      }
    }
    return self.clients.openWindow(targetUrl);
  })());
});
