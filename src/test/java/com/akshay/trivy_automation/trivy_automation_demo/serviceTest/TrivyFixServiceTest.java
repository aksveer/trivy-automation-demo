package com.akshay.trivy_automation.trivy_automation_demo.serviceTest;

import com.akshay.trivy_automation.trivy_automation_demo.dto.TrivyReport;
import com.akshay.trivy_automation.trivy_automation_demo.service.TrivyFixService;
import com.akshay.trivy_automation.trivy_automation_demo.service.TrivyFixServiceImpl;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.maven.model.Dependency;
import org.apache.maven.model.DependencyManagement;
import org.apache.maven.model.Model;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.core.io.ClassPathResource;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@ExtendWith(MockitoExtension.class)
class TrivyFixServiceTest {

    @InjectMocks
    private TrivyFixServiceImpl service;

    private TrivyReport trivyReport;

    @BeforeEach
    void setup() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        trivyReport = mapper.readValue(
                new ClassPathResource("example_report.json").getInputStream(),
                TrivyReport.class
        );
    }

    @Test
    void shouldExtractFixesFromTrivyJson() {

        Map<String, String> fixes = service.extractFixes(trivyReport);

        assertEquals(1, fixes.size());
        assertEquals(
                "2.17.2",
                fixes.get("org.apache.logging.log4j:log4j-core")
        );
    }

    @Test
    void shouldFindDirectDependency() {
        Model model = new Model();

        Dependency dep = new Dependency();
        dep.setGroupId("org.apache.logging.log4j");
        dep.setArtifactId("log4j-core");
        dep.setVersion("2.14.1");

        model.addDependency(dep);

        Optional<Dependency> result =
                service.findDirectDependency(model,
                        "org.apache.logging.log4j",
                        "log4j-core");

        assertTrue(result.isPresent());
    }

    @Test
    void shouldFindManagedDependency() {

        Dependency dep = new Dependency();
        dep.setGroupId("org.apache.logging.log4j");
        dep.setArtifactId("log4j-core");
        dep.setVersion("2.14.1");

        DependencyManagement dm = new DependencyManagement();
        dm.addDependency(dep);

        Model model = new Model();
        model.setDependencyManagement(dm);

        Optional<Dependency> result =
                service.findManagedDependency(model,
                        "org.apache.logging.log4j",
                        "log4j-core");

        assertTrue(result.isPresent());
    }

    @Test
    void shouldAddDependencyManagementForTransitiveDependency() throws Exception {

        Path tempPom = Files.createTempFile("pom", ".xml");

        Files.writeString(tempPom, """
        <project xmlns="http://maven.apache.org/POM/4.0.0">
          <modelVersion>4.0.0</modelVersion>
          <groupId>test</groupId>
          <artifactId>demo</artifactId>
          <version>1.0</version>
        </project>
    """);

        Map<String, String> fixes = Map.of(
                "org.apache.logging.log4j:log4j-core", "2.18.2"
        );

        //Model updated = service.updatePomFiles(fixes);

        //assertTrue(updated);

        //String content = Files.readString(tempPom);
        //assertTrue(content.contains("<dependencyManagement>"));
    }
}
