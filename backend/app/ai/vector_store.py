from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from typing import List, Dict, Any

class LogVectorStore:
    """
    Lightweight, high-performance in-memory Vector Store using TF-IDF and Cosine Similarity.
    Allows indexing parsed log events and searching for relevant context.
    Avoids compilation dependencies of FAISS on Windows while achieving excellent results.
    """
    def __init__(self):
        self.events: List[Dict[str, Any]] = []
        self.vectorizer = TfidfVectorizer(stop_words='english')
        self.tfidf_matrix = None

    def index_events(self, events: List[Dict[str, Any]]):
        """
        Indexes a list of parsed events.
        """
        self.events = events
        if not events:
            return

        # Prepare corpus from raw or message strings
        corpus = [
            f"User: {e.get('user', '')} | Action: {e.get('action', '')} | Msg: {e.get('message', '')} | Raw: {e.get('raw', '')}"
            for e in events
        ]
        
        try:
            self.tfidf_matrix = self.vectorizer.fit_transform(corpus)
        except Exception as e:
            print(f"Failed to fit TF-IDF vectorizer: {e}")
            self.tfidf_matrix = None

    def search(self, query: str, top_k: int = 10) -> List[Dict[str, Any]]:
        """
        Searches indexed events for semantic similarity to the query.
        """
        if not self.events or self.tfidf_matrix is None:
            return []

        try:
            query_vec = self.vectorizer.transform([query])
            similarities = cosine_similarity(query_vec, self.tfidf_matrix).flatten()
            
            # Get top_k indices sorted descending
            top_indices = similarities.argsort()[::-1][:top_k]
            
            results = []
            for idx in top_indices:
                # Include similarity score in result
                event_copy = self.events[idx].copy()
                event_copy["similarity_score"] = float(similarities[idx])
                results.append(event_copy)
                
            return results
        except Exception as e:
            print(f"Vector search failed: {e}")
            # Fallback to simple keyword search
            query_words = query.lower().split()
            results = []
            for e in self.events:
                score = 0
                text = f"{e.get('user','')} {e.get('action','')} {e.get('message','')} {e.get('raw','')}".lower()
                for word in query_words:
                    if word in text:
                        score += 1
                if score > 0:
                    e_copy = e.copy()
                    e_copy["similarity_score"] = score / len(query_words)
                    results.append(e_copy)
            
            # Sort by score
            results.sort(key=lambda x: x["similarity_score"], reverse=True)
            return results[:top_k]
