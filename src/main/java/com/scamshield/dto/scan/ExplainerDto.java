package com.scamshield.dto.scan;

public record ExplainerDto(
        String whatDetected,
        String whyDangerous,
        String howUserAffected,
        String whatToDo,
        String howToAvoid
) {}
