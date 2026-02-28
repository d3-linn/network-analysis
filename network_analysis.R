library(dplyr)
library(ggplot2)
library(stringr)
library(pROC)
library(tidyr)
library(caret)
library(rpart)
library(rpart.plot)

install.packages("pROC")
install.packages("dplyr")
install.packages("ggplot2")
install.packages("tidyr")
install.packages("caret")
install.packages("rpart")
install.packages("rpart.plot")

#  Load dataset
data <- read.csv("/Users/shwes/Downloads/UNSW-NB15_uncleaned.csv")

# select the 10 required columns
gpdata <- data %>%
  select(proto, dur, sbytes, dbytes, spkts, dpkts, state, ct_srv_dst, attack_cat, label)

# Clean numeric columns
numeric_cols <- c("dur","sbytes","dbytes","spkts","dpkts","ct_srv_dst")

for (col in numeric_cols) {
  gpdata[[col]] <- gsub("[^0-9\\.]", "", gpdata[[col]])   # keep digits.
  gpdata[[col]] <- as.numeric(gpdata[[col]])              # convert to numeric
}

#  Clean categorical columns
gpdata$proto      <- tolower(trimws(gpdata$proto))
gpdata$state      <- tolower(trimws(gpdata$state))
gpdata$attack_cat <- tolower(trimws(gpdata$attack_cat))
gpdata$label      <- as.factor(gpdata$label)

# Replace blank strings with NA
gpdata[gpdata == ""] <- NA


#clean numeric version of label
gpdata$label_clean <- gsub("[^0-9\\.]", "", gpdata$label)
gpdata$label_clean <- as.numeric(gpdata$label_clean)

# OUTLIER CHECKING USING IQR METHOD

check_outliers <- function(x, name) {
  Q1 <- quantile(x, 0.25, na.rm = TRUE)
  Q3 <- quantile(x, 0.75, na.rm = TRUE)
  IQR_value <- Q3 - Q1

  lower_bound <- Q1 - 1.5 * IQR_value
  upper_bound <- Q3 + 1.5 * IQR_value

  num_low  <- sum(x < lower_bound, na.rm = TRUE)
  num_high <- sum(x > upper_bound, na.rm = TRUE)

  cat("\n---- Outlier Check for:", name, "----\n")
  cat("Lower Bound:", lower_bound, "\n")
  cat("Upper Bound:", upper_bound, "\n")
  cat("Outliers Below:", num_low, "\n")
  cat("Outliers Above:", num_high, "\n")
}

# Apply to all numeric columns
for (col in numeric_cols) {
  check_outliers(gpdata[[col]], col)
}


# Winsorize outliers (5% and 95%)
winsorize <- function(x) {
  lower <- quantile(x, 0.05, na.rm=TRUE)
  upper <- quantile(x, 0.95, na.rm=TRUE)
  x <- pmin(pmax(x, lower), upper)
  return(x)
}

gpdata$dur_clean        <- winsorize(gpdata$dur)
gpdata$sbytes_clean     <- winsorize(gpdata$sbytes)
gpdata$dbytes_clean     <- winsorize(gpdata$dbytes)
gpdata$spkts_clean      <- winsorize(gpdata$spkts)
gpdata$dpkts_clean      <- winsorize(gpdata$dpkts)
gpdata$ct_srv_dst_clean <- winsorize(gpdata$ct_srv_dst)

# Grouping protocol types
gpdata$proto_group <- ifelse(gpdata$proto %in% c("tcp","udp","unas"), gpdata$proto, "other")
gpdata$proto_group <- as.factor(gpdata$proto_group)

# Create traffic type factor
gpdata <- gpdata %>%
  mutate(traffic_type = factor(ifelse(label_clean==1,"attack","normal"),
                               levels=c("normal","attack")))

#  Remove rows where label is missing
gpdata <- gpdata %>%
  filter(!is.na(label_clean))

gpdata <- gpdata %>%
  filter(!is.na(dur_clean))

gpdata <- gpdata %>%
  filter(!is.na(sbytes_clean))

gpdata <- gpdata %>%
  filter(!is.na(dbytes_clean))

gpdata <- gpdata %>%
  filter(!is.na(spkts_clean))

gpdata <- gpdata %>%
  filter(!is.na(dpkts_clean))

gpdata <- gpdata %>%
  filter(!is.na(state))

gpdata <- gpdata %>%
  filter(!is.na(ct_srv_dst_clean))

gpdata <- gpdata %>%
  filter(!is.na(attack_cat))

# Final validation
summary(gpdata)

str(gpdata)

desc_stats <- gpdata %>%
  group_by(proto_group, label_clean) %>%
  summarise(
    count = n(),
    mean_dur = mean(dur_clean, na.rm = TRUE),
    median_dur = median(dur_clean, na.rm = TRUE),
    sd_dur = sd(dur_clean, na.rm = TRUE)
  )

print(desc_stats)

# Convert to factor so colors work
gpdata$traffic_type <- as.factor(gpdata$traffic_type)

# Histogram with correct fill behavior
ggplot(gpdata, aes(x = dur_clean, fill = traffic_type)) +
  geom_histogram(bins = 50, alpha = 0.6, position = "identity") +
  scale_x_log10() +
  scale_fill_manual(values = c(
    "normal" = "skyblue",
    "attack" = "red"
  )) +
  labs(title = "Distribution of Flow Duration (Normal vs Attack)",
       x = "Duration (log scale)", y = "Count",
       fill = "Traffic Type") +
  theme_minimal()


# 2. Boxplot
ggplot(gpdata, aes(x = proto_group, y = dur_clean, fill = proto_group)) +
  geom_boxplot() +
  scale_y_log10() +
  scale_fill_manual(values = c(
    "tcp"   = "blue",
    "udp"   = "green",
    "unas"  = "red",
    "other" = "purple"
  )) +
  labs(title = "Flow Duration by Protocol",
       x = "Protocol", y = "Duration (log scale)") +
  theme_minimal() +
  theme(legend.position = "none")

# Create duration groups
gpdata$dur_group <- cut(
  gpdata$dur_clean,
  breaks = quantile(gpdata$dur_clean, c(0, 0.33, 0.66, 1), na.rm = TRUE),
  labels = c("Short", "Medium", "Long"),
  include.lowest = TRUE
)

# Chi-square test (THIS IS THE KEY DIAGNOSTIC TEST)
gpdata$proto_dur <- interaction(gpdata$proto_group, gpdata$dur_group)

chisq_res <- chisq.test(table(gpdata$proto_dur, gpdata$label_clean))
print(chisq_res)

# Diagnostic Heatmap showing attack frequency
ddata <- gpdata %>%
  group_by(proto_group, dur_group) %>%
  summarise(
    total = n(),
    attacks = sum(label_clean == 1),
    attack_rate = (attacks / total) * 100
  ) %>%
  ungroup()

ggplot(ddata, aes(x = dur_group, y = proto_group, fill = attack_rate)) +
  geom_tile(color = "white") +
  geom_text(aes(label = paste0(round(attack_rate, 1), "%")),
            color = "black", size = 4, fontface = "bold") +
  scale_fill_gradient2(
    low = "lightgreen",
    mid = "yellow",
    high = "red",
    midpoint = 50,
    limits = c(0, 100)
  ) +
  labs(
    title = "Diagnostic Heatmap: Protocol × Duration × Attack Frequency",
    subtitle = "Chi-square test confirms significant association",
    x = "Duration Group",
    y = "Protocol",
    fill = "Attack Rate (%)"
  ) +
  theme_minimal(base_size = 14)




# Prediction model
model <- glm(label_clean ~ proto_group + dur_clean,
             data = gpdata,
             family = binomial) #predicting true and false


# Predict attack probabilities
gpdata$attack_prob <- predict(model, type = "response")

# ROC curve #compare actual labels vs predicted probabilites
roc_obj <- roc(gpdata$label_clean, gpdata$attack_prob)
plot(roc_obj, main = "ROC Curve for Attack Prediction")

# Calculate AUC under ROC
auc_value <- auc(roc_obj)

#extract roc coordinates for ggplot
roc_coords <- coords(roc_obj, "all", ret = c("fpr", "tpr"))

#ggplot
ggplot(roc_coords, aes(x = fpr, y = tpr)) +
  geom_line(color = "black", size = 0.8) +
  geom_abline(linetype = "dashed", color = "blue") +
  labs(
    title = "ROC Curve for Attack Prediction (Logistic Model)",
    # Use 'auc_value' here now that it exists
    subtitle = paste("AUC =", round(auc_value, 4)),
    x = "False Positive Rate (1 - Specificity)",
    y = "True Positive Rate (Sensitivity)"
  ) +
  theme_minimal(base_size = 11)





# Find optimal threshold from ROC curve
coords_obj <- coords(
  roc_obj,
  "best",
  ret = c("threshold", "sensitivity", "specificity")
)

threshold <- coords_obj[["threshold"]]

cat("\n=== OPTIMAL PROBABILITY THRESHOLD ===\n")
cat("Optimal Threshold =", threshold, "\n")
cat("Sensitivity =", coords_obj[["sensitivity"]], "\n")
cat("Specificity =", coords_obj[["specificity"]], "\n")

# Apply alert rule based on threshold
gpdata$alert_rule <- ifelse(gpdata$attack_prob > threshold, "Alert", "Safe")

# Confusion Matrix
cat("\n=== CONFUSION MATRIX ===\n")
rule_table <- table(Predicted = gpdata$alert_rule,
                    Actual = gpdata$label_clean)
print(rule_table)

# Prescriptive Risk Matrix (same data but different purpose)
presc_data <- gpdata %>%
  filter(!is.na(dur_group), !is.na(proto_group), !is.na(label_clean)) %>%
  group_by(proto_group, dur_group) %>%
  summarise(
    total = n(),
    attacks = sum(label_clean == 1),
    attack_rate = (attacks / total) * 100
  ) %>%

  ungroup()

print(presc_data)

# Prescriptive Heatmap
ggplot(presc_data, aes(x = dur_group, y = proto_group, fill = attack_rate)) +
  geom_tile(color = "white", size = 1) +
  geom_text(aes(label = paste0(round(attack_rate, 1), "%")),
            color = "black", size = 4, fontface = "bold") +
  scale_fill_gradient2(
    low = "lightgreen",
    mid = "yellow",
    high = "red",
    midpoint = 50,
    limits = c(0, 100)
  ) +
  labs(
    title = "Prescriptive Risk Matrix: Protocol × Duration Combinations",
    subtitle = "Attack rates guide security alert rules",
    x = "Duration Group",
    y = "Protocol Group",
    fill = "Attack Rate (%)"
  ) +
  theme_minimal(base_size = 13) +
  theme(panel.grid = element_blank())



# Extra Feature: Duration Variability by Protocol and Attack Type
duration_variability <- gpdata %>%
  group_by(proto_group, label_clean) %>%
  summarise(
    count = n(),
    mean_dur = mean(dur_clean, na.rm = TRUE),
    sd_dur = sd(dur_clean, na.rm = TRUE),
    cv_dur = (sd_dur / mean_dur) * 100  # Coefficient of variation
  ) %>%
  mutate(traffic_type = ifelse(label_clean == 0, "Normal", "Attack"))

print(duration_variability)

# Visualization
ggplot(duration_variability, aes(x = proto_group, y = cv_dur, fill = traffic_type)) +
  geom_bar(stat = "identity", position = "dodge") +
  scale_fill_manual(values = c("Normal" = "skyblue", "Attack" = "salmon")) +
  labs(title = "Duration Variability by Protocol and Traffic Type",
       subtitle = "Coefficient of Variation (%) - Higher = More Inconsistent",
       x = "Protocol", y = "Variability (%)", fill = "Traffic Type") +
  theme_minimal()


#-------------------------------------------------------------------------------


#Objective2
#To investigate how source and destination byte volumes characterise and differentiate malicious traffic from legitimate network activity
#H0: Source and destination byte volumes do not differ significantly between normal and attack traffic.
#H1: Attack traffic exhibits distinct source and destination byte volume patterns compared with normal traffic.


gp_long <- gpdata %>%
  select(traffic_type, sbytes_clean, dbytes_clean) %>%
  pivot_longer(cols = c(sbytes_clean, dbytes_clean),
               names_to = "variable", values_to = "value")

# Box plots
ggplot(gp_long, aes(x = traffic_type, y = log10(value + 1))) +
  geom_boxplot() +
  facet_wrap(~ variable,
             labeller = labeller(variable = c(
               sbytes_clean = "Source bytes",
               dbytes_clean = "Destination bytes"
             ))) +
  labs(title = "Distributions of source/destination bytes by traffic type",
       x = "Traffic type",
       y = "log10(bytes + 1)")

# Density plots
ggplot(gp_long, aes(x = log10(value + 1), fill = traffic_type)) +
  geom_density(alpha = 0.4) +
  facet_wrap(~ variable,
             labeller = labeller(variable = c(
               sbytes_clean = "Source bytes",
               dbytes_clean = "Destination bytes"
             ))) +
  labs(title = "Density of source/destination bytes (log10 scale)",
       x = "log10(bytes + 1)",
       y = "Density")



# Keep only attack flows & top 5 attack categories
top_attacks <- gpdata %>%
  filter(traffic_type == "attack") %>%
  count(attack_cat, sort = TRUE) %>%
  slice_head(n = 5) %>%
  pull(attack_cat)

gp_attack <- gpdata %>%
  filter(
    traffic_type == "attack",
    attack_cat %in% top_attacks,
    !is.na(ratio_sd)
  )


median_ratio_df <- gp_attack %>%
  group_by(attack_cat) %>%
  summarise(
    median_ratio = median(ratio_sd, na.rm = TRUE),
    .groups = "drop"
  )


ggplot(median_ratio_df,
       aes(x = attack_cat,
           y = log10(median_ratio + 1),
           fill = attack_cat)) +
  geom_col() +
  theme_minimal() +
  theme(
    legend.position = "none",
    axis.text.x = element_text(angle = 45, hjust = 1)
  ) +
  labs(
    title = "Median Source/Destination Byte Ratio by Attack Category (Log Scale)",
    x = "Attack Category",
    y = "log10(Median Ratio + 1)"
  )


set.seed(123)
gp_sample <- gpdata %>% sample_n(min(20000, n()))

# Logistic regression model
model <- glm(
  traffic_type ~ log10(sbytes_clean + 1) + log10(dbytes_clean + 1),
  data = gp_sample,
  family = binomial
)

summary(model)

# Predicted probabilities and classes
gp_sample$pred_prob  <- predict(model, type = "response")
gp_sample$pred_class <- ifelse(gp_sample$pred_prob > 0.5, "attack", "normal")

# Confusion matrix & accuracy
table(Predicted = gp_sample$pred_class, Actual = gp_sample$traffic_type)
mean(gp_sample$pred_class == gp_sample$traffic_type)  # accuracy


ggplot(gp_sample,
       aes(x = traffic_type, y = pred_prob, fill = traffic_type)) +
  geom_boxplot(alpha = 0.8) +
  theme_minimal() +
  labs(
    title = "Predicted Probability of Attack by Traffic Type",
    x = "Actual Traffic Type",
    y = "Predicted Probability of Attack"
  )




attack_only <- gpdata %>% filter(traffic_type == "attack")

th_sbytes <- quantile(attack_only$sbytes_clean, 0.75, na.rm = TRUE)
th_dbytes <- quantile(attack_only$dbytes_clean, 0.75, na.rm = TRUE)

th_sbytes
th_dbytes

gpdata <- gpdata %>%
  mutate(alert_flag = ifelse(sbytes_clean > th_sbytes |
                               dbytes_clean > th_dbytes, 1, 0))

# Confusion table
table(Alert = gpdata$alert_flag, Actual = gpdata$traffic_type)

# Proportion flagged within each traffic type
alert_summary <- gpdata %>%
  group_by(traffic_type, alert_flag) %>%
  summarise(n = n(), .groups = "drop") %>%
  group_by(traffic_type) %>%
  mutate(prop = n / sum(n))

ggplot(alert_summary,
       aes(x = traffic_type,
           y = prop,
           fill = factor(alert_flag, labels = c("Not flagged", "Flagged")))) +
  geom_col() +
  theme_minimal() +
  labs(
    title = "Proportion of Flows Flagged by Byte-Volume Thresholds",
    x = "Traffic Type",
    y = "Proportion of Flows",
    fill = "Alert Status"
  )



##tatistical Hypothesis Testing

# Keep only rows that have normal/attack and no missing bytes
gp_test <- gpdata %>%
  filter(
    traffic_type %in% c("normal", "attack"),
    !is.na(sbytes_clean),
    !is.na(dbytes_clean)
  )

# Mann–Whitney U test for source bytes
test_sbytes <- wilcox.test(
  sbytes_clean ~ traffic_type,
  data = gp_test
)

test_sbytes


# Mann–Whitney U test for destination bytes
test_dbytes <- wilcox.test(
  dbytes_clean ~ traffic_type,
  data = gp_test
)

test_dbytes


# PLOT FOR STATISTICAL TEST RESULT
gp_test_long <- gp_test %>%
  select(traffic_type, sbytes_clean, dbytes_clean) %>%
  pivot_longer(
    cols = c(sbytes_clean, dbytes_clean),
    names_to = "variable",
    values_to = "value"
  )

ggplot(gp_test_long,
       aes(x = traffic_type,
           y = log10(value + 1),
           fill = traffic_type)) +
  geom_boxplot(alpha = 0.8) +
  facet_wrap(~ variable,
             labeller = labeller(variable = c(
               sbytes_clean = "Source Bytes",
               dbytes_clean = "Destination Bytes"
             ))) +
  theme_minimal() +
  labs(
    title = "Statistical Comparison of Byte Volumes Between Normal and Attack Traffic",
    x = "Traffic Type",
    y = "log10(Bytes + 1)"
  )

#-------------------------------------------------------------------------------


#Objective3
#To analyse how bidirectional packet counts between source and destination hosts are associated with different attack behaviours.
#H0: Source and destination packet counts are not associated with the presence or type of attack.
#H1: Specific patterns in source and destination packet counts are indicative of particular attack types or severities.



gp_long <- gpdata %>%
  select(traffic_type, spkts_clean, dpkts_clean) %>%
  pivot_longer(cols = c(spkts_clean, dpkts_clean),
               names_to = "variable", values_to = "value")



# Boxplot with custom colours
ggplot(gp_long, aes(x = traffic_type, y = log10(value + 1), fill = traffic_type)) +
  geom_boxplot() +
  scale_fill_manual(values = c("normal" = "#1f77b4", "attack" = "#ff7f0e")) +
  facet_wrap(~ variable) +
  labs(title = "Distributions of source/destination packets by traffic type",
       x = "Traffic type", y = "log10(bytes + 1)")


# DENSITY PLOT
# Density plot with custom colours
ggplot(gp_long, aes(x = log10(value + 1), fill = traffic_type)) +
  geom_density(alpha = 0.4) +
  facet_wrap(~variable, labeller = labeller(
    variable = c(
      spkts_clean = "Source Packets",
      dpkts_clean = "Destination Packets"
    )
  )) +
  labs(
    title = "Density of Source/Destination Packets",
    x = "log10(Packet Count + 1)",
    y = "Density"
  ) +
  scale_fill_manual(
    values = c("normal" = "#1f77b4", "attack" = "#ff7f0e"),
    name = "Traffic Type"
  )




# Keep only attack traffic with valid values
gp_attack <- gpdata %>%
  filter(traffic_type=="attack",
         !is.na(spkts_clean),
         !is.na(dpkts_clean),
         !is.na(attack_cat))

# Summarize: calculate median spkts and dpkts for each attack category
heatmap_df <- gp_attack %>%
  group_by(attack_cat) %>%
  summarise(median_spkts = median(spkts_clean, na.rm=TRUE),
            median_dpkts = median(dpkts_clean, na.rm=TRUE),
            .groups = "drop")

# Convert to long format for heatmap
heatmap_long <- heatmap_df %>%
  pivot_longer(cols = c(median_spkts, median_dpkts),
               names_to = "packet_type",
               values_to = "median_count")

# Heatmap
ggplot(heatmap_long, aes(x = attack_cat, y = packet_type, fill = log10(median_count + 1))) +
  geom_tile(color = "white") +
  scale_fill_gradient(low = "lightblue", high = "darkblue") +
  theme_minimal() +
  theme(axis.text.x = element_text(angle = 45, hjust = 1)) +
  labs(title = "Heatmap of Median Source/Destination Packets by Attack Category",
       x = "Attack Category", y = "Packet Type",
       fill = "log10(Median Count + 1)")




set.seed(123)
gp_sample <- gpdata %>% sample_n(min(20000, n()))

# Logistic regression
model <- glm(traffic_type ~ log10(spkts_clean+1) + log10(dpkts_clean+1),
             data=gp_sample, family=binomial)
summary(model)

# Predicted probabilities and classes
gp_sample$pred_prob <- predict(model, type="response")
gp_sample$pred_class <- ifelse(gp_sample$pred_prob > 0.5, "attack","normal")

# Confusion matrix and accuracy
table(Predicted=gp_sample$pred_class, Actual=gp_sample$traffic_type)
mean(gp_sample$pred_class == gp_sample$traffic_type)

# Boxplot of predicted probabilities
ggplot(gp_sample, aes(x=traffic_type, y=pred_prob, fill=traffic_type)) +
  geom_boxplot(alpha=0.8) +
  scale_fill_manual(values=c("normal"="#1f77b4", "attack"="#ff7f0e")) +
  theme_minimal() +
  labs(title="Predicted Probability of Attack by Traffic Type", x="Actual Traffic Type", y="Predicted Probability")




# Focus on attack traffic
attack_only <- gpdata %>% filter(traffic_type == "attack")

# Determine 75th percentile thresholds for packets
th_spkts <- quantile(attack_only$spkts_clean, 0.75, na.rm = TRUE)
th_dpkts <- quantile(attack_only$dpkts_clean, 0.75, na.rm = TRUE)

# Create alert flag based on thresholds
gpdata <- gpdata %>%
  mutate(alert_flag = ifelse(spkts_clean > th_spkts | dpkts_clean > th_dpkts, 1, 0))

# Confusion table
table(Alert = gpdata$alert_flag, Actual = gpdata$traffic_type)

# Calculate proportions for plotting
alert_summary <- gpdata %>%
  group_by(traffic_type, alert_flag) %>%
  summarise(n = n(), .groups = "drop") %>%
  group_by(traffic_type) %>%
  mutate(prop = n / sum(n))

# Plot proportions
ggplot(alert_summary,
       aes(x = traffic_type,
           y = prop,
           fill = factor(alert_flag, labels = c("Not flagged", "Flagged")))) +
  geom_col() +
  scale_fill_manual(values = c("Not flagged" = "#1f77b4", "Flagged" = "#ff7f0e")) +
  theme_minimal() +
  labs(
    title = "Proportion of Packet Flows Flagged by Thresholds",
    x = "Traffic Type",
    y = "Proportion of Flows",
    fill = "Alert Status"
  )



# Focus on attack traffic only
gp_attack <- gpdata %>%
  filter(traffic_type == "attack")

# Create a new feature: ratio of source packets to destination packets
# Adding 1 to denominator to avoid division by zero
gp_attack <- gp_attack %>%
  mutate(packet_ratio = spkts_clean / (dpkts_clean + 1))

# View summary of the new feature
summary(gp_attack$packet_ratio)

# Optional: create categories based on ratio thresholds for visualization
gp_attack <- gp_attack %>%
  mutate(ratio_category = case_when(
    packet_ratio < 0.5 ~ "Low",
    packet_ratio >= 0.5 & packet_ratio <= 2 ~ "Medium",
    packet_ratio > 2 ~ "High"
  ))

# Count of each category
table(gp_attack$ratio_category)

# Visualize the packet ratio distribution by attack category
ggplot(gp_attack, aes(x = attack_cat, y = packet_ratio, fill = ratio_category)) +
  geom_boxplot(alpha = 0.8) +
  scale_fill_manual(values = c("Low"="#1f77b4", "Medium"="#ff7f0e", "High"="#2ca02c")) +
  theme_minimal() +
  theme(axis.text.x = element_text(angle=45, hjust=1)) +
  labs(
    title = "Packet Ratio (Source/Destination) by Attack Category",
    x = "Attack Category",
    y = "Source/Destination Packet Ratio",
    fill = "Ratio Category")

#-------------------------------------------------------------------------------


#Objective4
#To evaluate how connection state and service connection frequency can be used to identify scanning, flooding and other attack activities.
#H0 : Connection state and connection count to destination services are not significantly associated with attack types.
#H1: Certain combinations of connection state and elevated connection counts to destination services are characteristic of scanning or denial‑of‑service attacks.



# --- Plot 1: Distribution of connection states (Normal vs Attack)
ggplot(gpdata, aes(x = state, fill = label_clean)) +
  geom_bar(position = "dodge") +
  labs(title = "Distribution of Connection States by Traffic Type",
       x = "Connection State", y = "Count",
       fill = "Label (0=Normal, 1=Attack)") +
  theme(axis.text.x = element_text(angle = 45, hjust = 1))

# --- Plot 2: Density of ct_srv_dst (Normal vs Attack)
ggplot(gpdata, aes(x = ct_srv_dst_clean, fill = label_clean)) +
  geom_density(alpha = 0.5) +
  labs(title = "Distribution of ct_srv_dst by Traffic Type",
       x = "ct_srv_dst (Winsorized)",
       y = "Density",
       fill = "Label (0=Normal, 1=Attack)")

# Focus on attack traffic
attack_only <- gpdata %>% filter(traffic_type == "attack")

# Determine 75th percentile thresholds for packets
th_spkts <- quantile(attack_only$spkts_clean, 0.75, na.rm = TRUE)
th_dpkts <- quantile(attack_only$dpkts_clean, 0.75, na.rm = TRUE)

# Create alert flag based on thresholds
gpdata <- gpdata %>%
  mutate(alert_flag = ifelse(spkts_clean > th_spkts | dpkts_clean > th_dpkts, 1, 0))

# Confusion table
table(Alert = gpdata$alert_flag, Actual = gpdata$traffic_type)

# Calculate proportions for plotting
alert_summary <- gpdata %>%
  group_by(traffic_type, alert_flag) %>%
  summarise(n = n(), .groups = "drop") %>%
  group_by(traffic_type) %>%
  mutate(prop = n / sum(n))

# Plot proportions
ggplot(alert_summary,
       aes(x = traffic_type,
           y = prop,
           fill = factor(alert_flag, labels = c("Not flagged", "Flagged")))) +
  geom_col() +
  scale_fill_manual(values = c("Not flagged" = "#1f77b4", "Flagged" = "#ff7f0e")) +
  theme_minimal() +
  labs(
    title = "Proportion of Packet Flows Flagged by Thresholds",
    x = "Traffic Type",
    y = "Proportion of Flows",
    fill = "Alert Status"
  )



# --- Chi-Square Test: state vs attack label ---
chisq_test <- chisq.test(table(gpdata$state, gpdata$label_clean))
print(chisq_test)

# --- Wilcoxon Test: ct_srv_dst between normal vs attack ---
wilcox_test <- wilcox.test(ct_srv_dst_clean ~ label_clean, data = gpdata)
print(wilcox_test)

# --- Boxplot for ct_srv_dst by label ---
ggplot(gpdata, aes(x = label_clean, y = ct_srv_dst_clean, fill = label_clean)) +
  geom_boxplot() +
  labs(title = "ct_srv_dst by Traffic Type",
       x = "Label (0=Normal, 1=Attack)",
       y = "ct_srv_dst_clean") +
  scale_fill_discrete(name = "Traffic Type")




#Prepare dataset for modelling
model_data <- gpdata %>%
  select(label_clean, state, ct_srv_dst_clean)

model_data$state <- factor(model_data$state)
model_data$label_clean <- factor(model_data$label_clean)

#Train-test split
set.seed(123)
index <- createDataPartition(model_data$label_clean, p = 0.7, list = FALSE)
train <- model_data[index, ]
test  <- model_data[-index, ]

# Logistic Regression Model
logit_model <- glm(label_clean ~ state + ct_srv_dst_clean,
                   data = train, family = "binomial")

summary(logit_model)

logit_pred <- predict(logit_model, test, type = "response")
logit_class <- ifelse(logit_pred > 0.5, 1, 0)
logit_class <- factor(logit_class, levels = c(0,1))
test$label_clean <- factor(test$label_clean, levels = c(0,1))

confusionMatrix(logit_class, test$label_clean)


# Decision Tree Model
tree_model <- rpart(label_clean ~ state + ct_srv_dst_clean,
                    data = train, method = "class")

rpart.plot(tree_model)

tree_pred <- predict(tree_model, test, type = "class")
confusionMatrix(tree_pred, test$label_clean)




# View complexity parameter table
printcp(tree_model)

# Extract & display rules
cat("\nExtracted Decision Tree Rules:\n")
rpart.plot::rpart.rules(tree_model)



# View complexity parameter table
printcp(tree_model)

# Extract & display rules
cat("\nExtracted Decision Tree Rules:\n")
rpart.plot::rpart.rules(tree_model)

#EXTRA FEATURE — STATE PERSISTENCE & CHURN

#State persistence (average ct_srv_dst per state)
state_persistence <- gpdata %>%
  group_by(state) %>%
  summarise(
    avg_ct_srv_dst = mean(ct_srv_dst_clean, na.rm = TRUE),
    median_ct_srv_dst = median(ct_srv_dst_clean, na.rm = TRUE),
    count = n()
  )

print(state_persistence)

#Plot state frequency (normal vs attack)
state_freq <- gpdata %>%
  group_by(state, label_clean) %>%
  summarise(count = n(), .groups = "drop")

ggplot(state_freq, aes(x = state, y = count, fill = label_clean)) +
  geom_bar(stat = "identity", position = "dodge") +
  labs(title = "State Frequency by Traffic Type",
       x = "Connection State",
       y = "Count",
       fill = "Label (0=Normal, 1=Attack)") +
  theme(axis.text.x = element_text(angle = 45, hjust = 1))

#State churn (number of unique states for each target freq)
state_churn <- gpdata %>%
  group_by(ct_srv_dst_clean) %>%
  summarise(unique_states = n_distinct(state))

head(state_churn)


