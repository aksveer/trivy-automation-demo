package com.akshay.trivy_automation.trivy_automation_demo.controller;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RequestMapping("/test")
@RestController
public class TestController {

    @GetMapping("/{testPathVariable}")
    public ResponseEntity<String> getTest(@PathVariable String testPathVariable) {
        return ResponseEntity.ok("Test Path Variable : " + testPathVariable);
    }

    @GetMapping("/requestParam")
    public ResponseEntity<String> getTestRequestParam(@RequestParam String requestParam) {
        return ResponseEntity.ok("Test Request Param: " + requestParam);
    }

    @GetMapping("/getRequestBody")
    public ResponseEntity<String> getTestRequestBody(@RequestBody String requestBody) {
        return ResponseEntity.ok(requestBody);
    }
}
