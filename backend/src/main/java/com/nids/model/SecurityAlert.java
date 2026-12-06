package com.nids.model;

public class SecurityAlert {

    private String alertType;
        private String severity;
        private String sourceIP;
        private String destinationIP;
            private String message;
        private long timestamp;



        public SecurityAlert(String alertType,
                             String severity,
                             String sourceIP,
                             String destinationIP,
                             String message, long timestamp) {

            this.alertType = alertType;
            this.severity = severity;
            this.sourceIP = sourceIP;
            this.destinationIP = destinationIP;
            this.message = message;
            this.timestamp = timestamp;
        }

        public String getAlertType()
        {
            return alertType;
        }

        public String getSeverity() {
            return severity;
        }

        public String getSourceIP() {
            return sourceIP;
        }

        public String getDestinationIP() {
            return destinationIP;
        }

        public String getMessage()
        {
            return message;
        }

        public long getTimestamp() {
            return timestamp;
        }
    }

