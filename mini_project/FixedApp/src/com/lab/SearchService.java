package com.lab;

public class SearchService {

    private static final String QUERY_TEMPLATE = "SELECT * FROM users WHERE name = ?";

    public String buildQuery(String name) {
        return QUERY_TEMPLATE;
    }

    public String getBoundParam(String name) {
        return name;
    }
}
