package com.lab;

public class SearchService {

    public String buildQuery(String name) {
        return "SELECT * FROM users WHERE name = '" + name + "'";
    }
}
