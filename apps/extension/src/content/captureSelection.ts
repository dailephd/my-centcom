/**
 * Manifest V3 Content Script for M03 Walking Skeleton.
 * Invariant: Captures ONLY elements marked with data-centcom-fixture-message.
 * Does not scrape arbitrary DOM or claim ChatGPT Web DOM verification.
 */

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.action === 'CAPTURE_SELECTION') {
    const fixtureElement = document.querySelector('[data-centcom-fixture-message]');

    if (!fixtureElement) {
      sendResponse({
        success: false,
        error: 'No element with [data-centcom-fixture-message] found in document',
      });
      return true;
    }

    const text = fixtureElement.textContent?.trim() ?? '';
    const conversationId =
      fixtureElement.getAttribute('data-centcom-conversation-id') ||
      'conversation.m03-fixture';

    sendResponse({
      success: true,
      text,
      conversationId,
      metadata: {
        tagName: fixtureElement.tagName,
        id: fixtureElement.id,
        url: window.location.href,
        hasExplicitMarker: true,
      },
    });
    return true;
  }

  return false;
});
