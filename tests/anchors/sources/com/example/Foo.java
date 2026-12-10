package com.example;

public class Foo {
    public static String bar(int a) {
        return "bar" + a;
    }

    public static String sig() {
        return "sig";
    }

    private static final String KEY = "k";

    public static String key() {
        return KEY;
    }

    public int hash() {
        return KEY.hashCode();
    }

    public String toString() {
        return "Foo";
    }
}
