/**
 * Manifest V3 Content Script for the M03/M04 fixture path.
 * Invariant: Captures ONLY elements marked with data-centcom-fixture-message.
 * Does not scrape arbitrary DOM or claim ChatGPT Web DOM verification.
 */

const FIXTURE_SELECTOR = '[data-centcom-fixture-message]';

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Only this extension's own worker may request a capture; page scripts cannot reach this listener.
  if (sender.id !== chrome.runtime.id) {
    return false;
  }

  if (message?.action === 'CAPTURE_SELECTION') {
    const fixtureElements = document.querySelectorAll(FIXTURE_SELECTOR);

    if (fixtureElements.length === 0) {
      sendResponse({
        success: false,
        error: 'No element with [data-centcom-fixture-message] found in document',
      });
      return true;
    }

    if (fixtureElements.length > 1) {
      sendResponse({
        success: false,
        error: 'Multiple [data-centcom-fixture-message] elements found; selection is ambiguous',
      });
      return true;
    }

    const fixtureElement = fixtureElements[0];
    const text = fixtureElement.textContent?.trim() ?? '';
    if (text.length === 0) {
      sendResponse({
        success: false,
        error: 'Fixture message element is empty',
      });
      return true;
    }

    const conversationId =
      fixtureElement.getAttribute('data-centcom-conversation-id') ||
      'conversation.m03-fixture';

    sendResponse({
      success: true,
      text,
      conversationId,
      sourceUrl: window.location.href,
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
