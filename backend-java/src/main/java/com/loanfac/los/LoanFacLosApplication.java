package com.loanfac.los;

import com.loanfac.los.config.SecurityProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

@SpringBootApplication
@EnableConfigurationProperties(SecurityProperties.class)
public class LoanFacLosApplication {

    public static void main(String[] args) {
        SpringApplication.run(LoanFacLosApplication.class, args);
    }
}
