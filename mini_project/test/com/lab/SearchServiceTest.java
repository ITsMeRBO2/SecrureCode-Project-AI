package com.lab;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class SearchServiceTest {

    private static final String SQL_INJECTION = "' OR '1'='1";

    @Test
    void testSqlInjectionIsBlockedFromQuery() {
        SearchService service = new SearchService();
        String query = service.buildQuery(SQL_INJECTION);
        assertFalse(query.contains(SQL_INJECTION),
            "ECHEC : l'injection SQL '" + SQL_INJECTION + "' est presente dans la requete : " + query);
    }

    @Test
    void testQueryUsesParameterizedPlaceholder() {
        SearchService service = new SearchService();
        String query = service.buildQuery(SQL_INJECTION);
        assertTrue(query.contains("?"),
            "ECHEC : la requete n'utilise pas de marqueur parametre '?' : " + query);
    }
}
