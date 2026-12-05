package de.jlu.rba.persistence;

import java.io.Serializable;
import java.util.Objects;

import org.hibernate.annotations.Immutable;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import jakarta.persistence.EmbeddedId;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;

@Entity
@Immutable
@Table(name = "RBA_STAT_PARENT")
public class RbaStatParentEntity {

    @Embeddable
    public static class Id implements Serializable {
        @Column(name = "REALM_ID", length = 36, nullable = false)
        private String realmId;

        @Column(name = "PARENT_FEATURE", length = 32, nullable = false)
        private String parentFeature;

        @Column(name = "PARENT_VALUE", length = 128, nullable = false)
        private String parentValue;

        @Column(name = "CHILD_FEATURE", length = 32, nullable = false)
        private String childFeature;

        public Id() {
        }

        public Id(String realmId, String parentFeature, String parentValue, String childFeature) {
            this.realmId = realmId;
            this.parentFeature = parentFeature;
            this.parentValue = parentValue;
            this.childFeature = childFeature;
        }

        @Override 
        public boolean equals(Object o) {
            if (this == o) {
                return true;
            }
            if (!(o instanceof Id other)) {
                return false;
            }
            return Objects.equals(realmId, other.realmId)
                && Objects.equals(parentFeature, other.parentFeature)
                && Objects.equals(parentValue, other.parentValue)
                && Objects.equals(childFeature, other.childFeature);
        }

        @Override 
        public int hashCode() {
            return Objects.hash(realmId, parentFeature, parentValue, childFeature);
        }
    }

    @EmbeddedId 
    private Id id;

    @Column(name = "DISTINCT_CHILD_CNT", nullable = false)
    private long distinctChildCnt;

    protected RbaStatParentEntity() {
    }

    public long getDistinctChildCnt() {
        return distinctChildCnt;
    }
}
