package com.akshay.trivy_automation.trivy_automation_demo.controllerTest;

import com.akshay.trivy_automation.trivy_automation_demo.controller.TrivyFixController;
import com.akshay.trivy_automation.trivy_automation_demo.service.TrivyFixService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.hamcrest.Matchers.containsString;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(TrivyFixController.class)
class TrivyFixControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private TrivyFixService fixService;

    @Test
    void shouldAcceptTrivyJsonAndReturnPRUrl() throws Exception {

        MockMultipartFile trivyFile =
                new MockMultipartFile(
                        "file",
                        "trivy.json",
                        "application/json",
                        Files.readAllBytes(
                                Path.of("src/test/resources/trivy-sample.json")
                        )
                );

        when(fixService.fixAndCreatePR(any()))
                .thenReturn("https://github.com/org/repo/pull/1");

        mockMvc.perform(
                        multipart("/api/v1/trivy/fix")
                                .file(trivyFile)
                )
                .andExpect(status().isOk())
                .andExpect(content().string(
                        containsString("github.com")
                ));
    }

}
