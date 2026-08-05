from src.models.inference.predictor import PhishGuardPredictor


def main():

    predictor = PhishGuardPredictor()

    print("=" * 60)
    print("PHISHGUARD URL DETECTOR")
    print("=" * 60)

    while True:

        url = input("\nEnter URL (or 'exit'): ").strip()

        if url.lower() == "exit":
            break

        result = predictor.predict(url)

        print("\nPrediction")
        print("-" * 40)
        print("URL:", result["url"])
        print("Prediction:", result["prediction"])
        print("Confidence:", result["confidence"], "%")
        print("Phishing Probability:", result["phishing_probability"], "%")
        print("Legitimate Probability:", result["legitimate_probability"], "%")


if __name__ == "__main__":
    main()