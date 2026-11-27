rule TwilightExample {
    strings:
        $marker = "TWILIGHT-YARA-EXAMPLE"
    condition:
        $marker
}
