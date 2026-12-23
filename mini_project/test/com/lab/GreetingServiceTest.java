package com.lab;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class GreetingServiceTest {

    private static final String XSS_PAYLOAD = "<script>alert(document.cookie)</script>";

    @Test
    void testXssPayloadIsEscaped() {
        GreetingService service = new GreetingService();
        String html = service.greet(XSS_PAYLOAD);
        assertFalse(html.contains("<script>"),
            "ECHEC : le payload XSS <script> apparaît en clair dans la réponse : " + html);
    }

    @Test
    void testHtmlEntitiesArePresent() {
        GreetingService service = new GreetingService();
        String html = service.greet(XSS_PAYLOAD);
        assertTrue(html.contains("&lt;"),
            "ECHEC : l'échappement HTML (&lt;) est absent de la réponse : " + html);
    }
}
